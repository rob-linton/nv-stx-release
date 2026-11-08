//! The pilot DELETE (XO ruling R2) over the publication tests' in-memory `MetadataAuthority` double: a PUT is
//! published through the real `publish`, then deleted.

use super::*;

use nv_stx_metadata::authority::{BucketRecordKey, Record, RecordKey};
use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState};
use nv_stx_types::Cbe;

use crate::pipeline::publication::tests::handoffs;
use crate::pipeline::publication::tests::{
    Case, KEY, Mem, block_on, bucket_ctx, context, head_key, read, seed_fence,
};
use crate::pipeline::publication::{PublishRequest, publish};
use crate::pipeline::versioning::tests::Aws;
use nv_stx_metadata::records::namespace_fence::{FenceState, NamespaceFence};
use nv_stx_metadata::records::policy_state::Versioning;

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
    delete_with(md, ctx, g, None, None)
}

/// [`delete`] with `versioning` bound and `marker` as the marker generation's byte.
fn delete_with(
    md: &Mem,
    ctx: &RequestContext,
    g: u8,
    versioning: Option<&dyn VersionPolicy>,
    marker: Option<u8>,
) -> Result<DeleteOutcome, NvStxError> {
    delete_full(md, ctx, g, versioning, marker, None)
}

/// [`delete_with`], also naming `removed` as its removal event's ID (a node with a built-in index).
fn delete_full(
    md: &Mem,
    ctx: &RequestContext,
    g: u8,
    versioning: Option<&dyn VersionPolicy>,
    marker: Option<u8>,
    removed: Option<OutboxEventId>,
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
            removed_event_id: removed,
            now_ns: 1_762_000_000_000_000_000,
            versioning,
            marker_generation: marker.map(generation),
        },
    ))
}

/// Publishes a 5-byte PUT at generation `g` (commit `c`) with `p` bound.
fn put_with(md: &Mem, ctx: &RequestContext, g: u8, c: u8, p: &dyn VersionPolicy) {
    let case = Case::new(g, c, &[5]);
    let req = PublishRequest {
        versioning: Some(p),
        ..case.req(ctx)
    };
    block_on(publish(md, &req)).unwrap();
}

/// Writes the bucket's 16 PolicyStripe rows at `generation`, as a policy or versioning commit does.
fn seed_stripes(md: &Mem, ctx: &RequestContext, generation: u64) {
    use nv_stx_metadata::authority::{PolicyStripeKey, STRIPES, StripeScope};
    use nv_stx_metadata::records::publication::PolicyStripe;
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    for stripe in 0..STRIPES {
        let key = PolicyStripeKey {
            scope: StripeScope::Bucket(bucket_ctx().bucket),
            stripe,
        }
        .encode(&scope)
        .unwrap();
        let mut body = Vec::new();
        PolicyStripe {
            policy_generation: generation,
        }
        .encode_body(&mut body)
        .unwrap();
        md.0.lock().unwrap().rows.insert(key, (body, 1));
    }
}

/// Every outbox event of `class` as (partition, commit order, payload bytes), read back through SEAM-03's outbox
/// codec.
fn events_of(
    md: &Mem,
    ctx: &RequestContext,
    class: nv_stx_metadata::outbox::EventClass,
) -> Vec<(u16, u64, Vec<u8>)> {
    use nv_stx_metadata::records::outbox::{OutboxEvent, event_type};
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    let s = md.0.lock().unwrap();
    let mut out = Vec::new();
    for p in 0..nv_stx_metadata::authority::OUTBOX_PARTITIONS {
        let r = nv_stx_metadata::authority::outbox_after_range(&scope, p, 0).unwrap();
        for (k, (b, _)) in s.rows.range(r.start..r.end) {
            let ev = OutboxEvent::decode_body(b, OutboxEvent::SCHEMA_VERSION).unwrap();
            if ev.r#type == event_type(class) {
                let order = u64::from_be_bytes(k[k.len() - 24..k.len() - 16].try_into().unwrap());
                out.push((p, order, ev.data));
            }
        }
    }
    out
}

/// S4.2 (h) follow-up: a DELETE that names an `object.version-deleted` event ID commits that event with the DELETE,
/// right after its `gc.handoff` in the object's partition, naming the removed version's generation, logical length and
/// content type (its version row is gone afterwards). DENY half: a DELETE that names none writes no such event (a node
/// without a built-in index pays nothing).
#[test]
fn s42h_a_delete_naming_the_event_commits_the_removed_versions_index_values() {
    use crate::pipeline::removed_event::Removed;
    use nv_stx_metadata::outbox::EventClass;
    let ctx = context();
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    let v = read::<ObjectVersion>(&md, &ctx, &version_key(GEN_A))
        .unwrap()
        .record;
    let id = OutboxEventId::from_bytes([0x27; 16]).unwrap();
    delete_full(&md, &ctx, GEN_A, None, None, Some(id)).unwrap();
    let handoff = events_of(&md, &ctx, EventClass::GcHandoff);
    let removed = events_of(&md, &ctx, EventClass::ObjectVersionDeleted);
    assert_eq!(handoff.len(), 1);
    assert_eq!(removed.len(), 1);
    let (p, order, data) = &removed[0];
    assert_eq!(
        (*p, *order),
        (handoff[0].0, handoff[0].1 + 1),
        "the handoff's partition, the next order"
    );
    assert_eq!(
        Removed::decode(data).unwrap(),
        Removed {
            bucket: bucket_ctx().bucket,
            key,
            generation: generation(GEN_A),
            length: v.logical_length,
            content_type: v.content_type,
        }
    );

    // DENY: no ID, no event (the handoff alone)
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    delete(&md, &ctx, GEN_A).unwrap();
    assert_eq!(events_of(&md, &ctx, EventClass::GcHandoff).len(), 1);
    assert!(events_of(&md, &ctx, EventClass::ObjectVersionDeleted).is_empty());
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

    // the same held locks on a versioned bucket with no provider: still refused, removing nothing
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
        err::ERR_FEATURE_NOT_INSTALLED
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

/// DENY (S4.6 slice 2, fail closed): with no provider, a DELETE on an Enabled or Suspended bucket is refused
/// `ERR_FEATURE_NOT_INSTALLED` (S3 501) and removes nothing, so no default ever decides a versioned DELETE.
#[test]
fn with_no_provider_a_versioned_bucket_answers_501_and_removes_nothing() {
    for v in [Versioning::Enabled, Versioning::Suspended] {
        let ctx = context();
        let md = Mem::default();
        seed_bucket(&md, &ctx, Versioning::Unversioned);
        put(&md, &ctx, GEN_A, 0x41);
        seed_bucket(&md, &ctx, v);
        let e = delete(&md, &ctx, GEN_A).unwrap_err();
        assert_eq!(e.code(), err::ERR_FEATURE_NOT_INSTALLED, "{v:?}");
        assert!(read::<ObjectHead>(&md, &ctx, &head_key()).is_some());
        assert!(read::<ObjectVersion>(&md, &ctx, &version_key(GEN_A)).is_some());
    }
}

const MARKER: u8 = 0x51;

/// ALLOW (S4.6 slice 2): with the provider bound, an Enabled bucket's DELETE removes nothing. A versioned delete
/// marker becomes current (version, order row of kind DeleteMarker and release row), the previous version stays
/// noncurrent with its null version unchanged, and nothing goes to reclamation.
#[test]
fn an_enabled_delete_writes_a_versioned_marker_and_removes_nothing() {
    let p = Aws { attachment: false };
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    seed_bucket(&md, &ctx, Versioning::Enabled);
    let o = delete_with(&md, &ctx, GEN_A, Some(&p), Some(MARKER)).unwrap();
    assert_eq!(
        o.marker,
        Some(WrittenMarker {
            generation: generation(MARKER),
            version: PublicVersion::Versioned,
        })
    );
    assert!(o.manifest_root.is_none());
    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap().record;
    assert_eq!(head.current, vec![MARKER; 16]);
    assert_eq!(head.current_kind, EntryKind::DeleteMarker as i32);
    assert_eq!(head.null_version, vec![GEN_A; 16]);
    assert_eq!(head.last_version_seq, 2);
    let m = read::<ObjectVersion>(&md, &ctx, &version_key(MARKER))
        .unwrap()
        .record;
    assert_eq!(m.kind, EntryKind::DeleteMarker as i32);
    assert_eq!(m.public_version, PublicVersionKind::Versioned as i32);
    assert!(m.manifest_root.is_none() && m.provider_attachment.is_empty());
    let order = ObjectVersionOrderKey {
        bucket: bucket_ctx().bucket,
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
        version_seq: 2,
    };
    assert_eq!(
        read::<ObjectVersionOrder>(&md, &ctx, &order)
            .unwrap()
            .record
            .kind,
        EntryKind::DeleteMarker as i32
    );
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(GEN_A)).is_some());
    assert!(handoffs(&md, &ctx).is_empty());
}

/// ALLOW (nv-stx5's ruling): a Suspended bucket's DELETE writes a `null` marker that replaces the key's null version,
/// and hands over ONLY that old null version; a Versioned noncurrent version stays.
#[test]
fn a_suspended_delete_writes_a_null_marker_and_hands_over_only_the_old_null() {
    let p = Aws { attachment: false };
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    seed_bucket(&md, &ctx, Versioning::Enabled);
    put_with(&md, &ctx, GEN_B, 0x42, &p);
    seed_bucket(&md, &ctx, Versioning::Suspended);
    let before = handoffs(&md, &ctx).len();
    let o = delete_with(&md, &ctx, GEN_B, Some(&p), Some(MARKER)).unwrap();
    assert_eq!(o.marker.unwrap().version, PublicVersion::Null);
    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap().record;
    assert_eq!(head.current, vec![MARKER; 16]);
    assert_eq!(head.null_version, vec![MARKER; 16]);
    let after = handoffs(&md, &ctx);
    assert_eq!(after.len(), before + 1);
    assert!(matches!(
        &after.last().unwrap().2,
        Handoff::Superseded { generation: g, .. } if *g == generation(GEN_A)
    ));
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(GEN_B)).is_some());
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(GEN_A)).is_some());
}

/// S4.6 slice 2 with a built-in index (XO, after nv-stx5's index consumer): a marker commits an `object.delete-marker`
/// event naming the version it hid, in `object.version-deleted`'s payload (its generation, logical length and content
/// type), in the same transaction, so the key stops being a search hit. Enabled: the event alone. Suspended: right after
/// the old null's `gc.handoff`, in its partition. DENY half: a marker DELETE that names no event ID writes none, and
/// no marker ever writes `object.version-deleted` (nothing was removed).
#[test]
fn a_marker_with_an_index_commits_the_hidden_versions_delete_marker_event() {
    use crate::pipeline::removed_event::Removed;
    use nv_stx_metadata::outbox::EventClass;
    let p = Aws { attachment: false };
    let ctx = context();
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    let id = OutboxEventId::from_bytes([0x27; 16]).unwrap();
    let hidden = |md: &Mem, g: u8| {
        let v = read::<ObjectVersion>(md, &ctx, &version_key(g))
            .unwrap()
            .record;
        Removed {
            bucket: bucket_ctx().bucket,
            key: key.clone(),
            generation: generation(g),
            length: v.logical_length,
            content_type: v.content_type,
        }
    };
    // Enabled
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    seed_bucket(&md, &ctx, Versioning::Enabled);
    let want = hidden(&md, GEN_A);
    delete_full(&md, &ctx, GEN_A, Some(&p), Some(MARKER), Some(id)).unwrap();
    let ev = events_of(&md, &ctx, EventClass::ObjectDeleteMarker);
    assert_eq!(ev.len(), 1);
    assert_eq!(Removed::decode(&ev[0].2), Some(want));
    assert!(events_of(&md, &ctx, EventClass::ObjectVersionDeleted).is_empty());
    // Suspended: the old null's handoff, then the marker's event in the same partition
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    seed_bucket(&md, &ctx, Versioning::Suspended);
    let want = hidden(&md, GEN_A);
    delete_full(&md, &ctx, GEN_A, Some(&p), Some(MARKER), Some(id)).unwrap();
    let handoff = events_of(&md, &ctx, EventClass::GcHandoff);
    let ev = events_of(&md, &ctx, EventClass::ObjectDeleteMarker);
    assert_eq!((handoff.len(), ev.len()), (1, 1));
    assert_eq!((ev[0].0, ev[0].1), (handoff[0].0, handoff[0].1 + 1));
    assert_eq!(Removed::decode(&ev[0].2), Some(want));
    // DENY: no event ID, no event (a node without a built-in index)
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    seed_bucket(&md, &ctx, Versioning::Enabled);
    delete_with(&md, &ctx, GEN_A, Some(&p), Some(MARKER)).unwrap();
    assert!(events_of(&md, &ctx, EventClass::ObjectDeleteMarker).is_empty());
}

/// S4.6 slice 3a (2a's M1): `If-None-Match: *` (G3) treats a key whose current version is a delete marker as absent,
/// as S3 does. DENY: over a current object version it is `IO_PRECONDITION_FAILED`. ALLOW: once a DELETE made a marker
/// current, the same conditional PUT publishes and becomes current.
#[test]
fn if_none_match_any_writes_over_a_current_delete_marker_only() {
    use crate::pipeline::engine::PutCondition;
    let p = Aws { attachment: false };
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    seed_bucket(&md, &ctx, Versioning::Enabled);
    let conditional = |g: u8, c: u8| {
        let case = Case::new(g, c, &[5]).with(PutCondition::IfNoneMatchAny);
        let req = PublishRequest {
            versioning: Some(&p),
            ..case.req(&ctx)
        };
        block_on(publish(&md, &req))
    };
    let e = conditional(GEN_B, 0x42).unwrap_err();
    assert_eq!(e.code(), io::IO_PRECONDITION_FAILED);
    delete_with(&md, &ctx, GEN_A, Some(&p), Some(MARKER)).unwrap();
    conditional(GEN_B, 0x43).unwrap();
    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap().record;
    assert_eq!(head.current, vec![GEN_B; 16]);
    assert_eq!(head.current_kind, EntryKind::Object as i32);
}

/// DENY (the F5 race): a versioning change that committed after the DELETE's snapshot (its stripes newer than the
/// BucketRecord the DELETE decided on) conflicts every attempt, and the DELETE never removes a version. PRESERVE: the
/// same DELETE with the stripes at the record's generation removes the current version of the unversioned bucket.
#[test]
fn a_delete_racing_a_versioning_change_conflicts_and_removes_nothing() {
    let p = Aws { attachment: false };
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    seed_stripes(&md, &ctx, 2);
    let e = delete_with(&md, &ctx, GEN_A, Some(&p), Some(MARKER)).unwrap_err();
    assert_eq!(e.code(), io::IO_PUBLISH_CONFLICT);
    assert_eq!(
        read::<ObjectHead>(&md, &ctx, &head_key())
            .unwrap()
            .record
            .current,
        vec![GEN_A; 16]
    );
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(GEN_A)).is_some());
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(MARKER)).is_none());

    seed_stripes(&md, &ctx, 1);
    let o = delete_with(&md, &ctx, GEN_A, Some(&p), Some(MARKER)).unwrap();
    assert!(o.marker.is_none());
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(GEN_A)).is_none());
}

/// DENY: a marker disposition without a kernel-minted marker generation is a wiring fault, and writes nothing.
#[test]
fn a_marker_without_its_generation_is_internal() {
    let p = Aws { attachment: false };
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    seed_bucket(&md, &ctx, Versioning::Enabled);
    let e = delete_with(&md, &ctx, GEN_A, Some(&p), None).unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL);
    assert_eq!(
        read::<ObjectHead>(&md, &ctx, &head_key())
            .unwrap()
            .record
            .current,
        vec![GEN_A; 16]
    );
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

// ---------------------------------------------------------------- S4.6 slice 3c: DELETE naming a version

const GEN_C: u8 = 0x33;

/// The selector `versionId=<g's token>`.
fn id_of(g: u8) -> PublicVersionSelector {
    PublicVersionSelector::Id(nv_stx_types::version::VersionToken::of(generation(g)))
}

/// A DELETE whose context names `selector`, bound to generation `g`, under a commit ID of its own (`g ^ 0x80`), so
/// several on one store never collide on their PublicationMarker.
fn delete_named(
    md: &Mem,
    selector: PublicVersionSelector,
    g: u8,
    versioning: Option<&dyn VersionPolicy>,
) -> Result<DeleteOutcome, NvStxError> {
    let ctx = crate::pipeline::publication::tests::context_naming(selector);
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    block_on(delete_current(
        md,
        &DeleteRequest {
            ctx: &ctx,
            bucket: bucket_ctx().bucket,
            key: &key,
            generation: generation(g),
            commit_id: CommitId::from_bytes([g ^ 0x80; 16]).unwrap(),
            handoff_event_id: OutboxEventId::from_bytes([g ^ 0x40; 16]).unwrap(),
            removed_event_id: None,
            now_ns: 1_762_000_000_000_000_000,
            versioning,
            marker_generation: Some(generation(MARKER)),
        },
    ))
}

/// An unversioned PUT of A (the null version), then Enabled and versioned PUTs of `more`, with the provider bound.
fn versioned_key(md: &Mem, ctx: &RequestContext, p: &dyn VersionPolicy, more: &[(u8, u8)]) {
    seed_bucket(md, ctx, Versioning::Unversioned);
    put(md, ctx, GEN_A, 0x41);
    seed_bucket(md, ctx, Versioning::Enabled);
    for &(g, c) in more {
        put_with(md, ctx, g, c, p);
    }
}

/// Every row of `g`'s version is present (version, order and release) or every one is gone.
fn version_rows(md: &Mem, ctx: &RequestContext, g: u8) -> (bool, bool, bool) {
    let v = read::<ObjectVersion>(md, ctx, &version_key(g));
    let seq = v.as_ref().map_or(0, |v| v.record.version_seq);
    let order = read::<ObjectVersionOrder>(
        md,
        ctx,
        &ObjectVersionOrderKey {
            bucket: bucket_ctx().bucket,
            key: ObjectKey::from_wire_bytes(KEY).unwrap(),
            version_seq: seq,
        },
    );
    let release = read::<VersionReleaseRow>(
        md,
        ctx,
        &VersionReleaseRowKey {
            bucket: bucket_ctx().bucket,
            key: ObjectKey::from_wire_bytes(KEY).unwrap(),
            generation: generation(g),
        },
    );
    (v.is_some(), order.is_some(), release.is_some())
}

/// ALLOW: in an Enabled bucket, `versionId=null` removes the noncurrent null version A (its version, order and release
/// rows, its manifest handed to reclamation) and nothing else: B stays current, the head names no null version and its
/// revision moves. No marker is written, whatever the provider decides for a key DELETE.
#[test]
fn a_named_delete_of_a_noncurrent_version_removes_only_it() {
    let p = Aws { attachment: false };
    let ctx = context();
    let md = Mem::default();
    versioned_key(&md, &ctx, &p, &[(GEN_B, 0x42)]);
    let before = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap();
    let handoffs_before = handoffs(&md, &ctx).len();
    let o = delete_named(&md, PublicVersionSelector::Null, GEN_A, Some(&p)).unwrap();
    assert_eq!(o.generation, generation(GEN_A));
    assert!(o.marker.is_none() && o.manifest_root.is_some());
    assert_eq!(version_rows(&md, &ctx, GEN_A), (false, false, false));
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(MARKER)).is_none());
    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap();
    assert_eq!(head.record.current, vec![GEN_B; 16]);
    assert!(head.record.null_version.is_empty());
    assert_eq!(head.revision, before.revision + 1);
    assert_eq!(head.record.summary, before.record.summary);
    let h = handoffs(&md, &ctx);
    assert_eq!(h.len(), handoffs_before + 1);
    assert!(matches!(
        &h.last().unwrap().2,
        Handoff::Deleted { generation: g, .. } if *g == generation(GEN_A)
    ));
    assert_eq!(version_rows(&md, &ctx, GEN_B), (true, true, true));
}

/// ALLOW: removing the current version makes the newest live older one current, with its own kind, summary and
/// manifest. C, then B, then A (the null version): each predecessor becomes current in turn, and the last removal
/// leaves a head with no current version that keeps `last_version_seq`. A delete marker's removal re-exposes the
/// version it hid.
#[test]
fn a_named_delete_of_the_current_version_makes_its_predecessor_current() {
    let p = Aws { attachment: false };
    let ctx = context();
    let md = Mem::default();
    versioned_key(&md, &ctx, &p, &[(GEN_B, 0x42), (GEN_C, 0x43)]);
    let b = read::<ObjectVersion>(&md, &ctx, &version_key(GEN_B))
        .unwrap()
        .record;
    delete_named(&md, id_of(GEN_C), GEN_C, Some(&p)).unwrap();
    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap().record;
    assert_eq!(head.current, vec![GEN_B; 16]);
    assert_eq!(head.current_kind, EntryKind::Object as i32);
    assert_eq!(head.manifest_root, b.manifest_root);
    let s = head.summary.unwrap();
    assert_eq!(
        (s.logical_length, s.etag, s.last_modified_ns),
        (b.logical_length, b.etag, b.committed_at_ns)
    );
    assert_eq!(head.null_version, vec![GEN_A; 16]);
    assert_eq!(head.last_version_seq, 3);
    delete_named(&md, id_of(GEN_B), GEN_B, Some(&p)).unwrap();
    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap().record;
    assert_eq!(head.current, vec![GEN_A; 16], "the null version is live");
    delete_named(&md, PublicVersionSelector::Null, GEN_A, Some(&p)).unwrap();
    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap().record;
    assert!(head.current.is_empty() && head.null_version.is_empty() && head.summary.is_none());
    assert_eq!(head.last_version_seq, 3);

    // a marker hides A; removing the marker by its own ID makes A current again
    let md = Mem::default();
    versioned_key(&md, &ctx, &p, &[]);
    delete_with(&md, &ctx, GEN_A, Some(&p), Some(MARKER)).unwrap();
    let before = handoffs(&md, &ctx).len();
    let o = delete_named(&md, id_of(MARKER), MARKER, Some(&p)).unwrap();
    assert!(o.manifest_root.is_none() && o.marker.is_none());
    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap().record;
    assert_eq!(head.current, vec![GEN_A; 16]);
    assert_eq!(head.current_kind, EntryKind::Object as i32);
    assert_eq!(version_rows(&md, &ctx, MARKER), (false, false, false));
    assert_eq!(
        handoffs(&md, &ctx).len(),
        before,
        "a marker has no manifest"
    );
}

/// DENY (fail closed): with no provider, an Enabled or Suspended bucket refuses a DELETE naming a version
/// `ERR_FEATURE_NOT_INSTALLED`, and one whose provider cannot answer `ERR_PROVIDER_UNAVAILABLE`; nothing is removed.
/// PRESERVE: an unversioned bucket's `versionId=null` removes its null version with no provider.
#[test]
fn a_named_delete_needs_the_provider_on_a_versioned_bucket() {
    let p = Aws { attachment: false };
    for v in [Versioning::Enabled, Versioning::Suspended] {
        let ctx = context();
        let md = Mem::default();
        versioned_key(&md, &ctx, &p, &[(GEN_B, 0x42)]);
        seed_bucket(&md, &ctx, v);
        let e = delete_named(&md, id_of(GEN_B), GEN_B, None).unwrap_err();
        assert_eq!(e.code(), err::ERR_FEATURE_NOT_INSTALLED, "{v:?}");
        let down = crate::pipeline::versioning::tests::Down;
        let e = delete_named(&md, id_of(GEN_B), GEN_B, Some(&down)).unwrap_err();
        assert_eq!(e.code(), err::ERR_PROVIDER_UNAVAILABLE, "{v:?}");
        assert_eq!(version_rows(&md, &ctx, GEN_B), (true, true, true));
    }
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    delete_named(&md, PublicVersionSelector::Null, GEN_A, None).unwrap();
    assert_eq!(version_rows(&md, &ctx, GEN_A), (false, false, false));
}

/// DENY: the version must be one the client can see, as the request named it. A token naming the null version's
/// generation (`Id`, but the version is `null`), `null` bound to a generation that is not the head's null version, and
/// an absent version are each `IO_NOT_FOUND`, removing nothing.
#[test]
fn a_named_delete_removes_only_the_version_the_selector_names() {
    let p = Aws { attachment: false };
    let ctx = context();
    let md = Mem::default();
    versioned_key(&md, &ctx, &p, &[(GEN_B, 0x42)]);
    for (selector, g) in [
        (id_of(GEN_A), GEN_A),
        (PublicVersionSelector::Null, GEN_B),
        (id_of(GEN_C), GEN_C),
    ] {
        let e = delete_named(&md, selector, g, Some(&p)).unwrap_err();
        assert_eq!(e.code(), io::IO_NOT_FOUND, "{selector:?}");
    }
    assert_eq!(version_rows(&md, &ctx, GEN_A), (true, true, true));
    assert_eq!(version_rows(&md, &ctx, GEN_B), (true, true, true));
}

/// The 3c lock condition, security-relevant. DENY: a version carrying a provider attachment (R5, where Object Lock and
/// retention state live) is not removed with no provider bound, with one that declares no attachments, with one that
/// cannot answer, or with a declaring one (core refuses every declaring provider until R5's provider path exists,
/// `versioning::bound`). ALLOW: the same version without the attachment is removed.
#[test]
fn a_version_with_provider_state_is_removed_only_while_its_provider_answers() {
    use nv_stx_types::id::{PackageId, ReleaseId};
    use nv_stx_types::{ArtifactDigest, ProviderAttachment, ProviderRef};
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    // the version as a lock provider would have written it: field 64 holds its retention state
    let provider = ProviderRef {
        package: PackageId::from_bytes([1; 16]).unwrap(),
        release: ReleaseId::from_bytes([2; 16]).unwrap(),
        release_digest: ArtifactDigest::from_cbe([0x5A; 32]),
    };
    let mut v = read::<ObjectVersion>(&md, &ctx, &version_key(GEN_A))
        .unwrap()
        .record;
    v.provider_attachment = ProviderAttachment::new(provider, 1, vec![0x42])
        .unwrap()
        .to_cbe_vec();
    let scope = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap();
    let write = |v: &ObjectVersion| {
        let mut body = Vec::new();
        v.encode_body(&mut body).unwrap();
        md.0.lock()
            .unwrap()
            .rows
            .insert(version_key(GEN_A).encode(&scope).unwrap(), (body, 1));
    };
    write(&v);
    let plain = Aws { attachment: false };
    let declaring = Aws { attachment: true };
    let down = crate::pipeline::versioning::tests::Down;
    for (versioning, want) in [
        (Some(&declaring as &dyn VersionPolicy), err::ERR_INTERNAL),
        (None, err::ERR_FEATURE_NOT_INSTALLED),
        (
            Some(&plain as &dyn VersionPolicy),
            err::ERR_FEATURE_NOT_INSTALLED,
        ),
        (
            Some(&down as &dyn VersionPolicy),
            err::ERR_PROVIDER_UNAVAILABLE,
        ),
    ] {
        let e = delete_named(&md, PublicVersionSelector::Null, GEN_A, versioning).unwrap_err();
        assert_eq!(e.code(), want);
        assert_eq!(version_rows(&md, &ctx, GEN_A), (true, true, true));
    }
    // ALLOW: without its provider state the version is removed, with or without the (non-declaring) provider
    v.provider_attachment.clear();
    write(&v);
    delete_named(&md, PublicVersionSelector::Null, GEN_A, Some(&plain)).unwrap();
    assert_eq!(version_rows(&md, &ctx, GEN_A), (false, false, false));
}
