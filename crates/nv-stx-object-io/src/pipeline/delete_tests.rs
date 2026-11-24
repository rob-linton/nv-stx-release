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
    seed_bucket_with(md, ctx, versioning, Vec::new());
}

/// [`seed_bucket`] with field 64 `field64` (S4.6 slice 2: present = Object Lock enabled).
fn seed_bucket_with(md: &Mem, ctx: &RequestContext, versioning: Versioning, field64: Vec<u8>) {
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
        provider_attachment: field64,
        folders_ever: false,
        require_whole_sha256: false,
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
    delete_full(md, ctx, g, None, None, None, &[])
}

fn delete_withdrawing(
    md: &Mem,
    ctx: &RequestContext,
    g: u8,
    withdraw: &[(CommitId, InternalGenerationId)],
) -> Result<DeleteOutcome, NvStxError> {
    delete_full(md, ctx, g, None, None, None, withdraw)
}

/// [`delete`] naming `removed` as its `object.version-deleted` event ID (a node with a built-in index).
fn delete_removing(
    md: &Mem,
    ctx: &RequestContext,
    g: u8,
    removed: Option<OutboxEventId>,
) -> Result<DeleteOutcome, NvStxError> {
    delete_full(md, ctx, g, None, None, removed, &[])
}

pub(crate) fn delete_with(
    md: &Mem,
    ctx: &RequestContext,
    g: u8,
    versioning: Option<&dyn VersionPolicy>,
    marker: Option<u8>,
) -> Result<DeleteOutcome, NvStxError> {
    delete_full(md, ctx, g, versioning, marker, None, &[])
}
fn delete_full(
    md: &Mem,
    ctx: &RequestContext,
    g: u8,
    versioning: Option<&dyn VersionPolicy>,
    marker: Option<u8>,
    removed: Option<OutboxEventId>,
    withdraw: &[(CommitId, InternalGenerationId)],
) -> Result<DeleteOutcome, NvStxError> {
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    let ids = ids_for(withdraw);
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
            withdraw,
            withdraw_ids: &ids,
            withdraw_chunks: &[],
            versioning,
            marker_generation: marker.map(generation),
            bypass_governance: false,
            metered: false,
            metering_event_id: None,
        },
    ))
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
    delete_removing(&md, &ctx, GEN_A, Some(id)).unwrap();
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

/// The audit IDs the tests mint for given-up commit `c` (derived from it, so each commit's are distinct and known).
fn ids_of(c: CommitId) -> WithdrawalIds {
    let x = |m: u8| (*c.as_bytes()).map(|b| b ^ m);
    WithdrawalIds {
        audit_event_id: AuditEventId::from_bytes(x(0x5A)).unwrap(),
        outbox_event_id: OutboxEventId::from_bytes(x(0xA5)).unwrap(),
        wake: None,
    }
}

fn ids_for(withdraw: &[(CommitId, InternalGenerationId)]) -> Vec<WithdrawalIds> {
    withdraw.iter().map(|&(c, _)| ids_of(c)).collect()
}

/// The DELETE's commit (as `delete_withdrawing` sets it).
const DELETE_COMMIT: [u8; 16] = [0xD0; 16];

/// S6.23 D2-2: every committed `io.object.withdrawn` audit event in the key's outbox partition, as `(outbox key, outbox
/// row, audit event)`, read back through SEAM-03's outbox key range and codec and SEAM-18's audit codec (independent
/// of the producer's builder).
fn withdrawn_events(
    md: &Mem,
    ctx: &RequestContext,
) -> Vec<(
    nv_stx_metadata::authority::OutboxEventKey,
    nv_stx_metadata::records::outbox::OutboxEvent,
    nv_stx_telemetry::audit::proto::AuditEvent,
)> {
    use nv_stx_metadata::authority::{OutboxEventKey, outbox_after_range};
    use nv_stx_metadata::records::outbox::OutboxEvent;
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    let p = gc_handoff::partition(bucket_ctx().bucket, &key);
    let r = outbox_after_range(&scope, p, 0).unwrap();
    let s = md.0.lock().unwrap();
    let mut out = Vec::new();
    for (k, (b, _)) in s.rows.range(r.start..r.end) {
        let ev = OutboxEvent::decode_body(b, OutboxEvent::SCHEMA_VERSION).unwrap();
        if ev.r#type != "nvstx.audit.required.v1" {
            continue;
        }
        let a = nv_stx_telemetry::audit::decode(&ev.data)
            .unwrap()
            .event()
            .clone();
        if a.kind_code == nv_stx_telemetry::audit::kinds::IO_OBJECT_WITHDRAWN {
            out.push((OutboxEventKey::decode_under(&scope, k).unwrap(), ev, a));
        }
    }
    out
}

/// S6.23 D2-2: asserts `got` is the `io.object.withdrawn` record of `w` in the key's T1 namespace stream, carried by a
/// transaction committing under `carrier`, naming `by` as `withdrawn_by` (`None`: absent, a blind DELETE), with the
/// DELETE's request ID and principal from its context.
fn assert_withdrawn_record(
    got: &(
        nv_stx_metadata::authority::OutboxEventKey,
        nv_stx_metadata::records::outbox::OutboxEvent,
        nv_stx_telemetry::audit::proto::AuditEvent,
    ),
    ctx: &RequestContext,
    w: &(CommitId, InternalGenerationId),
    carrier: [u8; 16],
    by: Option<[u8; 16]>,
) {
    use nv_stx_telemetry::audit::proto::{StreamKind, actor::Actor, audit_details::Details};
    let (k, ev, a) = got;
    let ids = ids_of(w.0);
    assert_eq!(k.event, ids.outbox_event_id);
    assert_eq!(ev.commit_id, carrier.to_vec(), "the carrying commit");
    assert_eq!(a.event_id, ids.audit_event_id.as_bytes().to_vec());
    assert_eq!(
        a.request_id,
        ctx.request_id().as_bytes().to_vec(),
        "the DELETE's request"
    );
    match a.actor.as_ref().and_then(|x| x.actor.as_ref()) {
        Some(Actor::Principal(p)) => assert_eq!(
            p.principal_id,
            ctx.principal().principal.as_bytes().to_vec(),
            "the DELETE's principal"
        ),
        other => panic!("not a principal actor: {other:?}"),
    }
    let stream = a.stream.as_ref().unwrap();
    assert_eq!(stream.stream_kind, StreamKind::T1 as i32);
    assert_eq!(stream.partition, k.partition.to_be_bytes().to_vec());
    match a.details.as_ref().and_then(|d| d.details.as_ref()) {
        Some(Details::IoObjectWithdrawn(d)) => {
            assert_eq!(d.commit_id, w.0.as_bytes().to_vec());
            assert_eq!(d.internal_generation, w.1.as_bytes().to_vec());
            assert_eq!(
                d.withdrawn_by,
                by.map(|b| b.to_vec()).unwrap_or_default(),
                "withdrawn_by"
            );
        }
        other => panic!("not io.object.withdrawn details: {other:?}"),
    }
}

/// S6.23 D2-2. ALLOW: each withdrawal of a committed DELETE commits with its own `io.object.withdrawn` audit record
/// (SEAM-05 E11, SEAM-18 T1), in the DELETE's one transaction, beside the DELETE's `gc.handoff`: the three outbox
/// events take three consecutive orders of the key's partition.
#[test]
fn d2_2_allow_each_withdrawal_commits_its_audit_record() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    let w = [given_up(0xE1, GEN_B), given_up(0xE2, 0x33)];
    delete_withdrawing(&md, &ctx, GEN_A, &w).unwrap();
    let got = withdrawn_events(&md, &ctx);
    assert_eq!(got.len(), 2, "one record per withdrawal");
    for wi in &w {
        let g = got
            .iter()
            .find(|g| g.0.event == ids_of(wi.0).outbox_event_id)
            .expect("its record");
        assert_withdrawn_record(g, &ctx, wi, DELETE_COMMIT, Some(DELETE_COMMIT));
    }
    // the PUT's io.object.published is order 1; the DELETE's gc.handoff and two records follow it, one order each
    let mut orders: Vec<u64> = got.iter().map(|g| g.0.commit_order).collect();
    orders.sort_unstable();
    assert_eq!(orders, vec![3, 4]);
}

/// S6.23 D2-2. DENY: a DELETE that does not commit writes no `io.object.withdrawn` record (nothing was withdrawn); a
/// DELETE that withdraws nothing writes none either.
#[test]
fn d2_2_deny_no_record_without_a_committed_withdrawal() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    let w = [given_up(0xE1, GEN_B)];
    assert_eq!(
        delete_withdrawing(&md, &ctx, GEN_B, &w).unwrap_err().code(),
        io::IO_PUBLISH_CONFLICT
    );
    assert!(withdrawn_events(&md, &ctx).is_empty(), "refused DELETE");
    delete(&md, &ctx, GEN_A).unwrap();
    assert!(withdrawn_events(&md, &ctx).is_empty(), "nothing withdrawn");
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

/// S6.23 GATE (single node: no resurrection of a deleted key), end to end through the default build's code. An answered
/// one-sync PUT whose publication was given up (`GEN_B`, commit 0xE1), then a committed DELETE of its key, then that
/// PUT's late publication, as a later start's replay would attempt it. DENY: the late publication is refused (its
/// marker key is taken by the withdrawal) and the key stays deleted: no head and no `GEN_B` version. PRESERVE (the
/// oracle): the same sequence with a DELETE that withdraws nothing lets the late publication land, so the key comes
/// back; the withdrawal is what stops it.
#[test]
fn s623_gate_a_deleted_key_never_comes_back_from_a_given_up_put() {
    let ctx = context();
    let late = Case::new(GEN_B, 0xE1, &[5]);
    // the key's current version (an unversioned DELETE keeps the head, with no current version)
    let current = |md: &Mem| {
        read::<ObjectHead>(md, &ctx, &head_key())
            .map(|h| h.record.current)
            .unwrap_or_default()
    };

    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    delete_withdrawing(&md, &ctx, GEN_A, &[given_up(0xE1, GEN_B)]).unwrap();
    assert!(current(&md).is_empty(), "deleted");
    assert!(
        block_on(publish(&md, &late.req(&ctx))).is_err(),
        "the given-up PUT never publishes after the DELETE"
    );
    assert!(current(&md).is_empty(), "the key stays deleted");
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(GEN_B)).is_none());

    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    delete(&md, &ctx, GEN_A).unwrap();
    assert!(current(&md).is_empty(), "deleted");
    block_on(publish(&md, &late.req(&ctx))).unwrap();
    assert_eq!(
        current(&md),
        generation(GEN_B).as_bytes().to_vec(),
        "without the withdrawal the key comes back"
    );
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
    // S6.23 D2-2 DENY: the skipped (settled) commit gets no record; the one withdrawn here gets exactly one
    let got = withdrawn_events(&md, &ctx);
    assert_eq!(got.len(), 1);
    assert_withdrawn_record(&got[0], &ctx, &w[1], DELETE_COMMIT, Some(DELETE_COMMIT));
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
    let ids = ids_for(withdraw);
    block_on(withdraw_given_up_only(
        md,
        &WithdrawRequest {
            ctx,
            bucket,
            key: &key,
            withdraw,
            withdraw_ids: &ids,
            withdraw_chunks: &[],
            now_ns: 1_762_000_000_000_000_000,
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
    // each commit's marker and audit row, plus the batch's one partition head write (S6.23 D2-2)
    assert!(WITHDRAW_BATCH * 2 + 1 < usize::from(nv_stx_metadata::authority::MAX_MUTATIONS));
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

/// S6.23 D2-2 on D2-3's path. ALLOW: the blind withdraw-only DELETE writes exactly one `io.object.withdrawn` record
/// per withdrawn commit, in that commit's batch transaction (its outbox row names the batch's own marker), with no
/// `withdrawn_by` and the DELETE's request ID and principal (the SEAM-18 owner's rule, 10 November 2026). DENY: a
/// settled (skipped) commit gets none. Two batches, so each batch carries its own records.
#[test]
fn d23_withdraw_only_writes_one_record_per_withdrawn_commit_and_none_for_settled() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let w: Vec<(CommitId, InternalGenerationId)> = (0..WITHDRAW_BATCH + 3)
        .map(|i| {
            let mut c = [0xB0; 16];
            c[..2].copy_from_slice(&u16::try_from(i).unwrap().to_be_bytes());
            (CommitId::from_bytes(c).unwrap(), generation(GEN_B))
        })
        .collect();
    // w[1] was settled by an earlier withdrawal
    let (k, body) = settled_row(&ctx, w[1]);
    md.0.lock().unwrap().rows.insert(k, (body, 1));
    let done = withdraw_only(&md, &ctx, bucket_ctx().bucket, &w).unwrap();
    assert_eq!(done.withdrawn.len(), w.len() - 1);
    let got = withdrawn_events(&md, &ctx);
    assert_eq!(got.len(), w.len() - 1, "one record per withdrawn commit");
    assert!(
        got.iter()
            .all(|g| g.0.event != ids_of(w[1].0).outbox_event_id),
        "none for the settled commit"
    );
    for (i, wi) in w.iter().enumerate() {
        if i == 1 {
            continue;
        }
        // each batch commits under its first still-absent commit's marker
        let carrier = if i < WITHDRAW_BATCH {
            w[0].0
        } else {
            w[WITHDRAW_BATCH].0
        };
        let g = got
            .iter()
            .find(|g| g.0.event == ids_of(wi.0).outbox_event_id)
            .expect("its record");
        assert_withdrawn_record(g, &ctx, wi, *carrier.as_bytes(), None);
    }
}

/// S6.23 M6b-2 (option R-a; the SEAM-18 owner's rule of 16 November 2026). ALLOW: a returning released node's
/// reconcile withdraws as the blind DELETE does (one marker each, one record each, in the batch's transaction). DENY:
/// its records never read as a user DELETE: the actor is the node's system principal, never the borrowed context's
/// principal; the action is 112 `membership.reconcile`, never the context's operation; no request or trace ID; no
/// `withdrawn_by`.
#[test]
fn m6b2_a_reconcile_withdraws_with_the_nodes_system_actor_and_action_112() {
    use nv_stx_telemetry::audit::proto::{actor::Actor, audit_details::Details};
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let w = [given_up(0xE5, GEN_B), given_up(0xE6, 0x34)];
    let ids = ids_for(&w);
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    let done = block_on(withdraw_reconciled(
        &md,
        &WithdrawRequest {
            ctx: &ctx,
            bucket: bucket_ctx().bucket,
            key: &key,
            withdraw: &w,
            withdraw_ids: &ids,
            withdraw_chunks: &[],
            now_ns: 1_762_000_000_000_000_000,
        },
        "nv-stx-storage",
        112,
    ))
    .unwrap();
    assert_eq!(done.withdrawn, vec![w[0].0, w[1].0]);
    assert!(marker_row(&md, &ctx, w[0].0).is_some() && marker_row(&md, &ctx, w[1].0).is_some());
    let got = withdrawn_events(&md, &ctx);
    assert_eq!(got.len(), 2, "one record per withdrawn commit");
    for (_, ev, a) in &got {
        assert_eq!(
            ev.commit_id,
            w[0].0.as_bytes().to_vec(),
            "the batch's own marker"
        );
        assert!(ev.trace_id.is_empty(), "no trace ID on the outbox row");
        match a.actor.as_ref().and_then(|x| x.actor.as_ref()) {
            Some(Actor::System(s)) => assert_eq!(s.service, "nv-stx-storage"),
            other => panic!("not the node's system actor: {other:?}"),
        }
        assert_eq!(
            a.action, 112,
            "membership.reconcile, never the context's operation"
        );
        assert_ne!(a.action, u32::from(ctx.operation().0));
        assert!(
            a.request_id.is_empty() && a.trace_id.is_empty(),
            "no request"
        );
        let Some(Details::IoObjectWithdrawn(d)) =
            a.details.as_ref().and_then(|d| d.details.as_ref())
        else {
            panic!("not io.object.withdrawn");
        };
        assert!(d.withdrawn_by.is_empty(), "withdrawn_by stays absent");
    }
}

/// S6.23 D2-2. DENY: audit IDs that do not pair with the withdrawals refuse the call before any transaction, so nothing
/// is withdrawn without its record (both paths).
#[test]
fn d2_2_unpaired_audit_ids_withdraw_nothing() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    let w = [given_up(0xE1, GEN_B), given_up(0xE2, 0x33)];
    let ids = ids_for(&w[..1]);
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    let commits_before = md.0.lock().unwrap().commits;
    let blind = block_on(withdraw_given_up_only(
        &md,
        &WithdrawRequest {
            ctx: &ctx,
            bucket: bucket_ctx().bucket,
            key: &key,
            withdraw: &w,
            withdraw_ids: &ids,
            withdraw_chunks: &[],
            now_ns: 1,
        },
    ));
    assert_eq!(blind.unwrap_err().code(), err::ERR_INTERNAL);
    let current = block_on(delete_current(
        &md,
        &DeleteRequest {
            ctx: &ctx,
            bucket: bucket_ctx().bucket,
            key: &key,
            generation: generation(GEN_A),
            commit_id: CommitId::from_bytes(DELETE_COMMIT).unwrap(),
            handoff_event_id: OutboxEventId::from_bytes([0x26; 16]).unwrap(),
            now_ns: 1,
            withdraw: &w,
            withdraw_ids: &ids,
            withdraw_chunks: &[],
            versioning: None,
            marker_generation: None,
            bypass_governance: false,
            removed_event_id: None,
            metered: false,
            metering_event_id: None,
        },
    ));
    assert_eq!(current.unwrap_err().code(), err::ERR_INTERNAL);
    assert_eq!(
        md.0.lock().unwrap().commits,
        commits_before,
        "no transaction"
    );
    assert!(marker_row(&md, &ctx, w[0].0).is_none());
    // PRESERVE: the same calls with paired IDs withdraw
    delete_withdrawing(&md, &ctx, GEN_A, &w).unwrap();
    assert!(marker_row(&md, &ctx, w[0].0).is_some());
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
        // task 6) its gc.handoff event, in the partition the PUT's audit event already opened; S6.23 (b2): and the
        // bucket's UnstampedDeleteMark (this DELETE writes no order stamp)
        assert_eq!(s.rows.len(), rows_before - 3 + 3);
        let m = s.markers.last().unwrap();
        assert_eq!(m.commit_id, vec![0xD0; 16]);
        assert_eq!(m.generation, vec![GEN_A; 16]);
    }
    assert_eq!(head.record.cleared_at_tso, 0);
    let mark = read::<nv_stx_metadata::records::delete_mark::UnstampedDeleteMark>(
        &md,
        &ctx,
        &nv_stx_metadata::authority::UnstampedDeleteMarkKey {
            bucket: bucket_ctx().bucket,
        },
    )
    .expect("the unstamped DELETE marks its bucket");
    assert_eq!(mark.record.bucket, bucket_ctx().bucket.as_bytes().to_vec());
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

/// S4.6 (Rob, q140): a node with `[metadata] versioning = "off"` binds no provider, so its DELETE is main's path before
/// S4.6: no PolicyStripe `get_for_update`. Oracle: the stripe is stale (generation 2 against the bucket's 1), which
/// the fenced DELETE above refuses; with no provider the same DELETE commits, and reads exactly one row fewer than the
/// fenced DELETE does once the stripe is current again.
#[test]
fn a_delete_with_no_provider_reads_no_stripe_even_when_stale() {
    let p = Aws { attachment: false };
    let ctx = context();
    let reads_of = |versioning: Option<&dyn VersionPolicy>, stripe: u64| {
        let md = Mem::default();
        seed_bucket(&md, &ctx, Versioning::Unversioned);
        put(&md, &ctx, GEN_A, 0x41);
        seed_stripes(&md, &ctx, stripe);
        md.0.lock().unwrap().single_reads = 0;
        delete_with(&md, &ctx, GEN_A, versioning, Some(MARKER)).unwrap();
        assert!(read::<ObjectVersion>(&md, &ctx, &version_key(GEN_A)).is_none());
        md.0.lock().map(|s| s.single_reads).unwrap()
    };
    // off: commits over a stale stripe, so the stripe was never read
    let off = reads_of(None, 2);
    // on: the same DELETE with the provider bound takes the one stripe read
    let on = reads_of(Some(&p), 1);
    assert_eq!(
        on,
        off + 1,
        "the provider's DELETE adds exactly the stripe read"
    );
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
    delete_named_by(md, selector, g, versioning, false)
}

/// [`delete_named`] whose verified token holds `RETENTION_BYPASS` when `bypass_governance` (S4.6).
fn delete_named_by(
    md: &Mem,
    selector: PublicVersionSelector,
    g: u8,
    versioning: Option<&dyn VersionPolicy>,
    bypass_governance: bool,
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
            bypass_governance,
            withdraw: &[],
            withdraw_ids: &[],
            withdraw_chunks: &[],
            metered: false,
            metering_event_id: None,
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

/// ALLOW (#1665's rule on DELETE ?versionId, recut review R-M1): a named DELETE removes the version's ObjectTags `0x15`
/// row with it, in an unversioned bucket (`versionId=null`, no provider) and in an Enabled one (`Id`), so no tag row
/// outlives its version. PRESERVE: the other version's tag row of the same key stays.
#[test]
fn a_named_delete_removes_the_versions_tags_row() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    seed_tags(&md, &ctx, GEN_A);
    seed_tags(&md, &ctx, GEN_B);
    delete_named(&md, PublicVersionSelector::Null, GEN_A, None).unwrap();
    assert_eq!(version_rows(&md, &ctx, GEN_A), (false, false, false));
    assert!(
        read::<ObjectTags>(&md, &ctx, &tags_key(GEN_A)).is_none(),
        "A's tag row is gone"
    );
    assert!(
        read::<ObjectTags>(&md, &ctx, &tags_key(GEN_B)).is_some(),
        "B's tag row stays"
    );

    let p = Aws { attachment: false };
    let md = Mem::default();
    versioned_key(&md, &ctx, &p, &[(GEN_B, 0x42)]);
    seed_tags(&md, &ctx, GEN_A);
    seed_tags(&md, &ctx, GEN_B);
    delete_named(&md, id_of(GEN_B), GEN_B, Some(&p)).unwrap();
    assert_eq!(version_rows(&md, &ctx, GEN_B), (false, false, false));
    assert!(
        read::<ObjectTags>(&md, &ctx, &tags_key(GEN_B)).is_none(),
        "B's tag row is gone"
    );
    assert!(
        read::<ObjectTags>(&md, &ctx, &tags_key(GEN_A)).is_some(),
        "A's tag row stays"
    );
}

/// S3.5 slice 2, condition 5 (SEAM-16 §3.17): every DELETE that removes a derived version removes its DerivedArtifact
/// 0x17 row in the same commit, so no lineage row outlives its version: the key DELETE of an unversioned bucket, and a
/// named DELETE (`versionId=null` with no provider, and `Id` in an Enabled bucket). PRESERVE: a DELETE of another
/// version of the key (in M1 a source's own DELETE is never blocked by a lineage that names it) commits and leaves the
/// derived version and its row alone.
#[test]
fn s35_a_delete_of_a_derived_version_removes_its_lineage_row_in_the_same_commit() {
    use crate::pipeline::publication::tests::{has_lineage_row, make_derived};
    let ctx = context();
    // the key DELETE (unversioned)
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    make_derived(&md, &ctx, GEN_A);
    assert!(has_lineage_row(&md, &ctx, GEN_A));
    let commits = md.0.lock().unwrap().commits;
    delete(&md, &ctx, GEN_A).unwrap();
    assert_eq!(md.0.lock().unwrap().commits, commits + 1, "one commit");
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(GEN_A)).is_none());
    assert!(
        !has_lineage_row(&md, &ctx, GEN_A),
        "the lineage row went with it"
    );

    // a named DELETE, versionId=null (no provider)
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    make_derived(&md, &ctx, GEN_A);
    delete_named(&md, PublicVersionSelector::Null, GEN_A, None).unwrap();
    assert_eq!(version_rows(&md, &ctx, GEN_A), (false, false, false));
    assert!(!has_lineage_row(&md, &ctx, GEN_A));

    // a named DELETE by Id in an Enabled bucket
    let p = Aws { attachment: false };
    let md = Mem::default();
    versioned_key(&md, &ctx, &p, &[(GEN_B, 0x42)]);
    make_derived(&md, &ctx, GEN_B);
    delete_named(&md, id_of(GEN_B), GEN_B, Some(&p)).unwrap();
    assert_eq!(version_rows(&md, &ctx, GEN_B), (false, false, false));
    assert!(!has_lineage_row(&md, &ctx, GEN_B));

    // PRESERVE: another version's DELETE leaves the derived version and its row alone
    let md = Mem::default();
    versioned_key(&md, &ctx, &p, &[(GEN_B, 0x42)]);
    make_derived(&md, &ctx, GEN_A);
    delete_named(&md, id_of(GEN_B), GEN_B, Some(&p)).unwrap();
    assert_eq!(version_rows(&md, &ctx, GEN_B), (false, false, false));
    assert_eq!(version_rows(&md, &ctx, GEN_A), (true, true, true));
    assert!(
        has_lineage_row(&md, &ctx, GEN_A),
        "another version's DELETE keeps it"
    );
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

/// A limited bucket's usage shard holding `committed` bytes, nothing reserved.
fn seed_shard(md: &Mem, ctx: &RequestContext, committed: u64) {
    use nv_stx_metadata::records::quota::{SCOPE_KIND_BUCKET, UsageCounterShard};
    let k = crate::pipeline::quota::shard_key(bucket_ctx().bucket);
    let rec = UsageCounterShard {
        scope_kind: SCOPE_KIND_BUCKET,
        scope_id: bucket_ctx().bucket.as_bytes().to_vec(),
        dimension: u32::from(k.dimension),
        shard: u32::from(k.shard),
        allowance: 0,
        committed: i64::try_from(committed).unwrap(),
        reserved: 0,
        fence: 0,
        constraint_generation: 0,
        updated_tso_ms: 0,
        coverage: 0,
        sealed: false,
    };
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    let key = k.encode(&scope).unwrap();
    let mut body = Vec::new();
    rec.encode_body(&mut body).unwrap();
    md.0.lock().unwrap().rows.insert(key, (body, 1));
}

/// SEAM-21 INV-ADM-03 (#1743's quota over #1620's named DELETE): a versioned bucket counts every version, so a DELETE
/// naming one frees that version's bytes in its own transaction, as a key DELETE frees the current one's. DENY: one the
/// selector does not name (`IO_NOT_FOUND`) frees nothing. ALLOW: naming B frees B's bytes and leaves A's counted.
#[test]
fn a_named_delete_frees_the_removed_versions_bytes_and_a_refused_one_nothing() {
    let p = Aws { attachment: false };
    let ctx = context();
    let md = Mem::default();
    versioned_key(&md, &ctx, &p, &[(GEN_B, 0x42)]);
    let len = |g| {
        read::<ObjectVersion>(&md, &ctx, &version_key(g))
            .unwrap()
            .record
            .logical_length
    };
    let (a, b) = (len(GEN_A), len(GEN_B));
    assert!(b > 0, "harness: B holds bytes");
    seed_shard(&md, &ctx, a + b);
    let counted = |md: &Mem| crate::pipeline::quota::tests::shard(md, &ctx, bucket_ctx().bucket);
    let e = delete_named(&md, id_of(GEN_C), GEN_C, Some(&p)).unwrap_err();
    assert_eq!(e.code(), io::IO_NOT_FOUND);
    assert_eq!(counted(&md), Some((i64::try_from(a + b).unwrap(), 0)));
    delete_named(&md, id_of(GEN_B), GEN_B, Some(&p)).unwrap();
    assert_eq!(version_rows(&md, &ctx, GEN_B), (false, false, false));
    assert_eq!(counted(&md), Some((i64::try_from(a).unwrap(), 0)));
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

// ---- S4.6 Object Lock slice 1: legal hold (legal_hold.rs) and the destructive gates ----

use crate::pipeline::legal_hold::{LegalHoldRequest, get_legal_hold, put_legal_hold};
use crate::pipeline::versioning::LegalHold;
use crate::pipeline::versioning::tests::{Locking, held_field64, lock_enabled_field64};

/// S4.6 slice 2: the bucket made Object Lock enabled (versioning Enabled with [`Locking`]'s field 64), as a lock-enabled
/// CreateBucket or PutObjectLockConfiguration leaves it; a hold is placed only in such a bucket.
fn lock_enable(md: &Mem, ctx: &RequestContext) {
    seed_bucket_with(md, ctx, Versioning::Enabled, lock_enabled_field64());
}

/// A legal-hold write of `hold` on generation `g` as the request named it (`selector`), under a fresh commit ID.
fn hold_with(
    md: &Mem,
    selector: PublicVersionSelector,
    g: u8,
    hold: LegalHold,
    versioning: Option<&dyn VersionPolicy>,
) -> Result<(), NvStxError> {
    static NEXT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0x01);
    let c = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let ctx = crate::pipeline::publication::tests::context_naming(selector);
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    block_on(put_legal_hold(
        md,
        &LegalHoldRequest {
            ctx: &ctx,
            bucket: bucket_ctx().bucket,
            key: &key,
            generation: generation(g),
            commit_id: CommitId::from_bytes([0xE0, c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
                .unwrap(),
            versioning,
        },
        hold,
    ))
    .map(|_| ())
}

fn hold(md: &Mem, selector: PublicVersionSelector, g: u8, h: LegalHold) -> Result<(), NvStxError> {
    hold_with(md, selector, g, h, Some(&Locking))
}

fn hold_of(md: &Mem, selector: PublicVersionSelector, g: u8) -> Result<LegalHold, NvStxError> {
    let ctx = crate::pipeline::publication::tests::context_naming(selector);
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    block_on(get_legal_hold(
        md,
        &LegalHoldRequest {
            ctx: &ctx,
            bucket: bucket_ctx().bucket,
            key: &key,
            generation: generation(g),
            commit_id: CommitId::from_bytes([0xEF; 16]).unwrap(),
            versioning: Some(&Locking),
        },
    ))
}

/// The XO's slice-1 pair. DENY: while version B's legal hold is ON, DELETE ?versionId of exactly B is refused
/// `LK_LEGAL_HOLD_ACTIVE` and every row of B stays; so is the noncurrent null version A's with `versionId=null`, and
/// the current version B is untouched by A's hold. ALLOW: once OFF, the same DELETE removes B. GetObjectLegalHold
/// reads ON, then OFF.
#[test]
fn a_legal_hold_refuses_the_version_delete_until_it_is_off() {
    let ctx = context();
    let md = Mem::default();
    versioned_key(&md, &ctx, &Locking, &[(GEN_B, 0x42)]);
    lock_enable(&md, &ctx);
    assert_eq!(hold_of(&md, id_of(GEN_B), GEN_B).unwrap(), LegalHold::Off);
    hold(&md, id_of(GEN_B), GEN_B, LegalHold::On).unwrap();
    assert_eq!(hold_of(&md, id_of(GEN_B), GEN_B).unwrap(), LegalHold::On);
    let e = delete_named(&md, id_of(GEN_B), GEN_B, Some(&Locking)).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::lk::LK_LEGAL_HOLD_ACTIVE);
    assert_eq!(version_rows(&md, &ctx, GEN_B), (true, true, true));
    // the null version, held by name; the current version is another
    hold(&md, PublicVersionSelector::Null, GEN_A, LegalHold::On).unwrap();
    let e = delete_named(&md, PublicVersionSelector::Null, GEN_A, Some(&Locking)).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::lk::LK_LEGAL_HOLD_ACTIVE);
    assert_eq!(version_rows(&md, &ctx, GEN_A), (true, true, true));
    assert_eq!(
        read::<ObjectHead>(&md, &ctx, &head_key())
            .unwrap()
            .record
            .current,
        vec![GEN_B; 16]
    );
    // OFF: the same DELETE succeeds
    hold(&md, id_of(GEN_B), GEN_B, LegalHold::Off).unwrap();
    assert_eq!(hold_of(&md, id_of(GEN_B), GEN_B).unwrap(), LegalHold::Off);
    delete_named(&md, id_of(GEN_B), GEN_B, Some(&Locking)).unwrap();
    assert_eq!(version_rows(&md, &ctx, GEN_B), (false, false, false));
}

/// SEAM-03 R5 conditions 2 and 4: a hold write rewrites only field 64 of the version row, at its revision + 1, every
/// other field byte-identical; ON writes exactly one valid attachment and OFF removes it (never zero bytes). An OFF on
/// a version with no lock state writes no row.
#[test]
fn a_legal_hold_write_changes_only_field_64() {
    let ctx = context();
    let md = Mem::default();
    versioned_key(&md, &ctx, &Locking, &[(GEN_B, 0x42)]);
    lock_enable(&md, &ctx);
    let before = read::<ObjectVersion>(&md, &ctx, &version_key(GEN_B)).unwrap();
    hold(&md, id_of(GEN_B), GEN_B, LegalHold::Off).unwrap();
    assert_eq!(
        read::<ObjectVersion>(&md, &ctx, &version_key(GEN_B))
            .unwrap()
            .revision,
        before.revision,
        "OFF with no lock state writes nothing"
    );
    hold(&md, PublicVersionSelector::Current, GEN_B, LegalHold::On).unwrap();
    let on = read::<ObjectVersion>(&md, &ctx, &version_key(GEN_B)).unwrap();
    assert_eq!(on.revision, before.revision + 1);
    assert_eq!(on.record.provider_attachment, held_field64());
    assert_eq!(
        ObjectVersion {
            provider_attachment: Vec::new(),
            ..on.record.clone()
        },
        before.record
    );
    hold(&md, id_of(GEN_B), GEN_B, LegalHold::Off).unwrap();
    let off = read::<ObjectVersion>(&md, &ctx, &version_key(GEN_B)).unwrap();
    assert_eq!(off.revision, before.revision + 2);
    assert_eq!(off.record, before.record);
}

/// DENY, each with nothing written: a hold outside an Enabled bucket (`LK_OBJECT_LOCK_NOT_ENABLED`); no provider
/// keeping lock state (none bound, or a versioning-only one: `ERR_FEATURE_NOT_INSTALLED`); at `Current`, a generation
/// that is no longer current (`IO_PUBLISH_CONFLICT`); a named version that does not exist, and a delete marker
/// (`IO_NOT_FOUND`).
#[test]
fn a_legal_hold_is_refused_where_it_cannot_apply() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    let e = hold(&md, PublicVersionSelector::Current, GEN_A, LegalHold::On).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::lk::LK_OBJECT_LOCK_NOT_ENABLED);
    let md = Mem::default();
    versioned_key(&md, &ctx, &Locking, &[(GEN_B, 0x42)]);
    // lock-enabled, so each refusal below is for its own reason, not the bucket's
    lock_enable(&md, &ctx);
    for p in [None, Some(&Aws { attachment: false } as &dyn VersionPolicy)] {
        let e = hold_with(&md, id_of(GEN_B), GEN_B, LegalHold::On, p).unwrap_err();
        assert_eq!(e.code(), err::ERR_FEATURE_NOT_INSTALLED);
    }
    let e = hold(&md, PublicVersionSelector::Current, GEN_A, LegalHold::On).unwrap_err();
    assert_eq!(e.code(), io::IO_PUBLISH_CONFLICT);
    let e = hold(&md, id_of(0x3F), 0x3F, LegalHold::On).unwrap_err();
    assert_eq!(e.code(), io::IO_NOT_FOUND);
    // a key DELETE writes a marker over B; the marker holds no lock state
    delete_with(&md, &ctx, GEN_B, Some(&Locking), Some(MARKER)).unwrap();
    let e = hold(&md, id_of(MARKER), MARKER, LegalHold::On).unwrap_err();
    assert_eq!(e.code(), io::IO_NOT_FOUND);
    assert!(
        read::<ObjectVersion>(&md, &ctx, &version_key(GEN_B))
            .unwrap()
            .record
            .provider_attachment
            .is_empty()
    );
}

/// S4.6 Object Lock slice 2 step 2c, legal hold over the lock-enabled CreateBucket. ALLOW: a bucket whose record
/// holds what a lock-enabled CreateBucket writes (versioning Enabled and `lock_enabled_at_create`'s field 64, the
/// helper storage's create calls) admits a hold, and GetObjectLegalHold reads it ON. DENY on the same object: a plain
/// Enabled bucket (versioning Enabled, no field 64, as PutBucketVersioning leaves a bucket created without the header)
/// refuses it `LK_OBJECT_LOCK_NOT_ENABLED`, and the version keeps no lock state.
#[test]
fn a_legal_hold_needs_a_bucket_created_lock_enabled() {
    use crate::pipeline::versioning::lock_enabled_at_create;
    let ctx = context();
    let md = Mem::default();
    versioned_key(&md, &ctx, &Locking, &[(GEN_B, 0x42)]);
    // DENY: Enabled by PutBucketVersioning alone
    seed_bucket_with(&md, &ctx, Versioning::Enabled, Vec::new());
    let e = hold(&md, id_of(GEN_B), GEN_B, LegalHold::On).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::lk::LK_OBJECT_LOCK_NOT_ENABLED);
    assert!(
        read::<ObjectVersion>(&md, &ctx, &version_key(GEN_B))
            .unwrap()
            .record
            .provider_attachment
            .is_empty()
    );
    // ALLOW: the record a lock-enabled CreateBucket writes
    let field64 = lock_enabled_at_create(Some(&Locking)).unwrap();
    seed_bucket_with(&md, &ctx, Versioning::Enabled, field64);
    hold(&md, id_of(GEN_B), GEN_B, LegalHold::On).unwrap();
    assert_eq!(hold_of(&md, id_of(GEN_B), GEN_B).unwrap(), LegalHold::On);
}

/// SEAM-03 R5 condition 3 on the paths that displace the null version. DENY: with the null version A held, a
/// Suspended PUT (which would hand A off) and a Suspended key DELETE (whose `null` marker would) are refused
/// `LK_LEGAL_HOLD_ACTIVE`, and A stays the null version. ALLOW: once A's hold is OFF, the Suspended PUT commits (clearing a hold is admitted in any bucket; placing one only in a lock-enabled one).
#[test]
fn a_held_null_version_is_never_displaced() {
    let ctx = context();
    let md = Mem::default();
    versioned_key(&md, &ctx, &Locking, &[(GEN_B, 0x42)]);
    lock_enable(&md, &ctx);
    hold(&md, PublicVersionSelector::Null, GEN_A, LegalHold::On).unwrap();
    // S4.6 slice 2: a lock-enabled bucket never becomes Suspended (BucketRecord check and CP-019's keeps_lock refuse
    // it), so the Suspended bucket here has no field 64: the state slice-1 data can be in (a hold placed in an Enabled
    // bucket that was later suspended). The destructive gates key on the version's lock state, however it got there.
    seed_bucket(&md, &ctx, Versioning::Suspended);
    let case = Case::new(0x33, 0x43, &[5]);
    let req = PublishRequest {
        versioning: Some(&Locking),
        ..case.req(&ctx)
    };
    let e = block_on(publish(&md, &req)).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::lk::LK_LEGAL_HOLD_ACTIVE);
    let e = delete_with(&md, &ctx, GEN_B, Some(&Locking), Some(MARKER)).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::lk::LK_LEGAL_HOLD_ACTIVE);
    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap();
    assert_eq!(head.record.null_version, vec![GEN_A; 16]);
    assert_eq!(head.record.current, vec![GEN_B; 16]);
    // OFF is admitted in the Suspended bucket (only placing a hold needs a lock-enabled one), and then the PUT commits
    hold(&md, PublicVersionSelector::Null, GEN_A, LegalHold::Off).unwrap();
    let e = hold(&md, PublicVersionSelector::Null, GEN_A, LegalHold::On).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::lk::LK_OBJECT_LOCK_NOT_ENABLED);
    block_on(publish(&md, &req)).unwrap();
}

// ---- S4.6 Object Lock slice 2: a hold only in a lock-enabled bucket (SEAM-16 nv-stx6 conditions 2 and 4) ----

/// The pair nv-stx6 condition 4 asks for. DENY: versioning Enabled but the bucket not lock-enabled (no field 64):
/// placing a hold is `LK_OBJECT_LOCK_NOT_ENABLED`, with or without trusted time (the admission comes before the time judgement), and nothing is written (the version row keeps its revision and has no
/// field 64). ALLOW: the same bucket once lock-enabled: the hold is placed.
#[test]
fn a_hold_needs_a_lock_enabled_bucket_not_only_an_enabled_one() {
    let ctx = context();
    let md = Mem::default();
    versioned_key(&md, &ctx, &Locking, &[(GEN_B, 0x42)]);
    let before = read::<ObjectVersion>(&md, &ctx, &version_key(GEN_B)).unwrap();
    for selector in [id_of(GEN_B), PublicVersionSelector::Current] {
        let e = hold(&md, selector, GEN_B, LegalHold::On).unwrap_err();
        assert_eq!(e.code(), nv_stx_errors::lk::LK_OBJECT_LOCK_NOT_ENABLED);
    }
    let after = read::<ObjectVersion>(&md, &ctx, &version_key(GEN_B)).unwrap();
    assert_eq!(after.revision, before.revision, "nothing written");
    assert!(after.record.provider_attachment.is_empty());
    lock_enable(&md, &ctx);
    hold(&md, id_of(GEN_B), GEN_B, LegalHold::On).unwrap();
    let on = read::<ObjectVersion>(&md, &ctx, &version_key(GEN_B)).unwrap();
    assert_eq!(on.record.provider_attachment, held_field64());
    assert_eq!(hold_of(&md, id_of(GEN_B), GEN_B).unwrap(), LegalHold::On);
}

/// nv-stx6 condition 2: a bucket field 64 the bound provider does not own (another release) is refused, never treated
/// as an unlocked bucket: placing and clearing a hold are both `ERR_FEATURE_NOT_INSTALLED`, and the version keeps its
/// hold. A provider that cannot decide refuses clearing as well as placing (`ERR_PROVIDER_UNAVAILABLE`, as
/// `removal_gate` does), and the hold stays.
#[test]
fn a_foreign_bucket_attachment_or_an_unavailable_provider_changes_no_hold() {
    use nv_stx_types::id::ReleaseId;
    use nv_stx_types::{ProviderAttachment, ProviderRef};
    let ctx = context();
    let md = Mem::default();
    versioned_key(&md, &ctx, &Locking, &[(GEN_B, 0x42)]);
    lock_enable(&md, &ctx);
    hold(&md, id_of(GEN_B), GEN_B, LegalHold::On).unwrap();
    let held = read::<ObjectVersion>(&md, &ctx, &version_key(GEN_B)).unwrap();
    let down = crate::pipeline::versioning::tests::Down;
    for h in [LegalHold::Off, LegalHold::On] {
        let e = hold_with(&md, id_of(GEN_B), GEN_B, h, Some(&down)).unwrap_err();
        assert_eq!(e.code(), err::ERR_PROVIDER_UNAVAILABLE);
    }
    let o = crate::pipeline::versioning::tests::lock_owner();
    let foreign = ProviderAttachment::new(
        ProviderRef {
            release: ReleaseId::from_bytes([0x5E; 16]).unwrap(),
            ..o.provider
        },
        o.schema,
        vec![0xB1, 0, 0, 0],
    )
    .unwrap()
    .to_cbe_vec();
    seed_bucket_with(&md, &ctx, Versioning::Enabled, foreign);
    for h in [LegalHold::Off, LegalHold::On] {
        let e = hold(&md, id_of(GEN_B), GEN_B, h).unwrap_err();
        assert_eq!(e.code(), err::ERR_FEATURE_NOT_INSTALLED);
    }
    let after = read::<ObjectVersion>(&md, &ctx, &version_key(GEN_B)).unwrap();
    assert_eq!(after.revision, held.revision, "nothing written");
    assert_eq!(after.record.provider_attachment, held_field64());
}

// ---- S4.6 Object Lock slice 2 step 2d: G11, a default rule is never applied without qualified time ----

use crate::pipeline::publication::RetentionJudgement;
use crate::pipeline::versioning::tests::rule_field64;

/// Publishes a 5-byte PUT at generation `g` (commit `c`) with [`Locking`] bound, judged `retention`.
fn publish_locked(
    md: &Mem,
    ctx: &RequestContext,
    g: u8,
    c: u8,
    retention: RetentionJudgement,
) -> Result<crate::pipeline::publication::PublishOutcome, NvStxError> {
    let case = Case::new(g, c, &[5]);
    let req = PublishRequest {
        versioning: Some(&Locking),
        retention,
        ..case.req(ctx)
    };
    block_on(publish(md, &req))
}

/// Owner ruling nv-stx-8c 7(ii) and 8. DENY: a PUT into a lock-enabled bucket whose default rule needs a qualified
/// "now" (none: `InTransaction(None)`, every build today) is refused `LK_TIME_UNQUALIFIED` by G11 inside the
/// publication transaction, and nothing is written: no head, no version, not one row more. ALLOW (7(v)): the same
/// bucket with no rule publishes, as an Enabled bucket's version.
#[test]
fn g11_refuses_a_put_under_a_default_rule_without_qualified_time() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket_with(&md, &ctx, Versioning::Enabled, rule_field64());
    let rows_before = md.0.lock().unwrap().rows.len();
    let e = publish_locked(
        &md,
        &ctx,
        GEN_A,
        0x41,
        RetentionJudgement::InTransaction(None),
    )
    .unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::lk::LK_TIME_UNQUALIFIED);
    assert_eq!(e.effect(), nv_stx_errors::Effect::None, "nothing committed");
    assert!(read::<ObjectHead>(&md, &ctx, &head_key()).is_none());
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(GEN_A)).is_none());
    assert_eq!(
        md.0.lock().unwrap().rows.len(),
        rows_before,
        "no row written"
    );
    // ALLOW: a lock-enabled bucket with no rule publishes; the version carries no lock state of its own
    seed_bucket_with(&md, &ctx, Versioning::Enabled, lock_enabled_field64());
    publish_locked(
        &md,
        &ctx,
        GEN_A,
        0x41,
        RetentionJudgement::InTransaction(None),
    )
    .unwrap();
    let v = read::<ObjectVersion>(&md, &ctx, &version_key(GEN_A)).unwrap();
    assert!(v.record.provider_attachment.is_empty());
    assert_eq!(
        read::<ObjectHead>(&md, &ctx, &head_key())
            .unwrap()
            .record
            .current,
        vec![GEN_A; 16]
    );
}

/// The race of owner ruling nv-stx-8c 8: a rule set between admission and W6. Admission judged the bucket's field 64 as
/// its view read it (lock-enabled, no rule: admitted); the rule then commits; G11 judges the field 64 the publication
/// transaction reads, refuses `LK_TIME_UNQUALIFIED`, and nothing is published (the storage caller then abandons the
/// candidate). PRESERVE: an unlocked bucket publishes with no provider bound and keeps field 64 absent.
#[test]
fn g11_refuses_when_a_rule_lands_between_admission_and_publication() {
    use crate::pipeline::versioning::default_retention_gate;
    let ctx = context();
    let md = Mem::default();
    seed_bucket_with(&md, &ctx, Versioning::Enabled, lock_enabled_field64());
    // admission (W1), on what it read: no rule
    assert!(default_retention_gate(Some(&Locking), &lock_enabled_field64(), None).is_ok());
    // a PutObjectLockConfiguration with a rule commits before W6
    seed_bucket_with(&md, &ctx, Versioning::Enabled, rule_field64());
    let e = publish_locked(
        &md,
        &ctx,
        GEN_A,
        0x41,
        RetentionJudgement::InTransaction(None),
    )
    .unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::lk::LK_TIME_UNQUALIFIED);
    assert!(read::<ObjectHead>(&md, &ctx, &head_key()).is_none());
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(GEN_A)).is_none());
    // PRESERVE: an unlocked (unversioned) bucket, no provider bound: published, field 64 stays absent on the bucket
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(GEN_A)).is_some());
    let b = read::<BucketRecord>(
        &md,
        &ctx,
        &BucketRecordKey {
            bucket: bucket_ctx().bucket,
        },
    )
    .unwrap();
    assert!(b.record.provider_attachment.is_empty(), "field 64 absent");
}

/// The reconciled D1 condition (nv-stx5): a one-sync PUT answered before a rule was added is judged at its order stamp
/// and never refused at publication (refusing it would lose an acknowledged PUT). ALLOW: `DecidedAtStamp` publishes
/// although the bucket now has a rule. DENY (the same store, the same rule): the two-sync judgement refuses.
#[test]
fn a_put_decided_at_its_stamp_is_never_re_judged_at_publication() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket_with(&md, &ctx, Versioning::Enabled, rule_field64());
    let e = publish_locked(
        &md,
        &ctx,
        GEN_B,
        0x42,
        RetentionJudgement::InTransaction(None),
    )
    .unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::lk::LK_TIME_UNQUALIFIED);
    publish_locked(&md, &ctx, GEN_A, 0x41, RetentionJudgement::DecidedAtStamp).unwrap();
    assert_eq!(
        read::<ObjectHead>(&md, &ctx, &head_key())
            .unwrap()
            .record
            .current,
        vec![GEN_A; 16]
    );
}

// ---- S4.6 Object Lock retention (retention.rs) ----

use crate::pipeline::retention::{RetentionRequest, get_retention, put_retention};
use crate::pipeline::versioning::{Retention, RetentionMode};
use nv_stx_errors::lk;
use nv_stx_locks::retention::RetentionAuthz;
use nv_stx_locks::time::{QualifiedNow, TimeEvidenceId, TimeState, TimeUnavailable, UnixMillis};

/// A qualified "now" of [1 000 000, 1 000 040] ms.
const NOW_LOWER: i64 = 1_000_000;
const NOW_UPPER: i64 = 1_000_040;

fn qualified() -> QualifiedNow {
    QualifiedNow::new(
        UnixMillis::from_millis(NOW_LOWER),
        UnixMillis::from_millis(NOW_UPPER),
        nv_stx_types::generation::TimePolicyGeneration::new(1).unwrap(),
        TimeEvidenceId::new(1).unwrap(),
        nv_stx_types::id::NodeId::from_bytes([7; 16]).unwrap(),
    )
    .unwrap()
}

const PUT_ONLY: RetentionAuthz = RetentionAuthz {
    may_put_retention: true,
    may_bypass_governance: false,
    bypass_header: false,
};
const BYPASS: RetentionAuthz = RetentionAuthz {
    may_put_retention: true,
    may_bypass_governance: true,
    bypass_header: true,
};

fn ret(mode: RetentionMode, until: i64) -> Retention {
    Retention {
        mode,
        retain_until: UnixMillis::from_millis(until),
    }
}

/// A retention write on GEN_B by version ID, under a fresh commit ID; `time` false: this node has no trusted time.
fn set_ret(
    md: &Mem,
    r: Option<Retention>,
    authz: RetentionAuthz,
    time: bool,
) -> Result<(), NvStxError> {
    static NEXT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0x01);
    let c = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let ctx = crate::pipeline::publication::tests::context_naming(id_of(GEN_B));
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    let q = qualified();
    let now = if time {
        Ok(&q)
    } else {
        Err(TimeUnavailable {
            state: TimeState::Unqualified,
        })
    };
    block_on(put_retention(
        md,
        &RetentionRequest {
            ctx: &ctx,
            bucket: bucket_ctx().bucket,
            key: &key,
            generation: generation(GEN_B),
            commit_id: CommitId::from_bytes([0xD0, c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
                .unwrap(),
            versioning: Some(&Locking),
        },
        r,
        &authz,
        now,
    ))
    .map(|_| ())
}

fn ret_of(md: &Mem) -> Option<Retention> {
    let ctx = crate::pipeline::publication::tests::context_naming(id_of(GEN_B));
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    block_on(get_retention(
        md,
        &RetentionRequest {
            ctx: &ctx,
            bucket: bucket_ctx().bucket,
            key: &key,
            generation: generation(GEN_B),
            commit_id: CommitId::from_bytes([0xDF; 16]).unwrap(),
            versioning: Some(&Locking),
        },
    ))
    .unwrap()
}

/// S4.6 slice 2 (XO ruling, 12 November 2026; S3: a retention needs Object Lock enabled on the bucket), the pair
/// agreed with nv-stx7. DENY: versioning Enabled but the bucket not lock-enabled (no field 64): setting a retention is
/// `LK_OBJECT_LOCK_NOT_ENABLED`, with or without trusted time (the admission comes before the time judgement), and nothing is written (the version row keeps its
/// revision and has no field 64). ALLOW: the same bucket once lock-enabled: the retention is set and read back.
#[test]
fn a_retention_needs_a_lock_enabled_bucket_not_only_an_enabled_one() {
    let ctx = context();
    let md = Mem::default();
    versioned_key(&md, &ctx, &Locking, &[(GEN_B, 0x42)]);
    let before = read::<ObjectVersion>(&md, &ctx, &version_key(GEN_B)).unwrap();
    let g = ret(RetentionMode::Governance, NOW_UPPER + 60_000);
    // with or without trusted time: the bucket's refusal is permanent, never the retryable LK_TIME_UNQUALIFIED
    for time in [true, false] {
        let e = set_ret(&md, Some(g), PUT_ONLY, time).unwrap_err();
        assert_eq!(e.code(), lk::LK_OBJECT_LOCK_NOT_ENABLED, "time {time}");
    }
    let after = read::<ObjectVersion>(&md, &ctx, &version_key(GEN_B)).unwrap();
    assert_eq!(after.revision, before.revision, "nothing written");
    assert!(after.record.provider_attachment.is_empty());
    lock_enable(&md, &ctx);
    set_ret(&md, Some(g), PUT_ONLY, true).unwrap();
    assert_eq!(ret_of(&md), Some(g));
}

/// ALLOW: a first COMPLIANCE retention with a future date is stored and read back, beside a legal hold that stays;
/// an extension needs no trusted time. DENY, each with the stored retention unchanged: shortening COMPLIANCE, even
/// with the bypass permission and header (`LK_COMPLIANCE_IMMUTABLE`); a date not after now
/// (`LK_RETAIN_UNTIL_NOT_FUTURE`); a first set without trusted time (`LK_TIME_UNQUALIFIED`, the product answer); and
/// DELETE ?versionId of the retained version (`LK_COMPLIANCE_IMMUTABLE`, every row kept).
#[test]
fn compliance_retention_is_set_extended_and_never_shortened() {
    let ctx = context();
    let md = Mem::default();
    versioned_key(&md, &ctx, &Locking, &[(GEN_B, 0x42)]);
    lock_enable(&md, &ctx);
    let first = ret(RetentionMode::Compliance, NOW_UPPER + 60_000);
    let e = set_ret(&md, Some(first), PUT_ONLY, false).unwrap_err();
    assert_eq!(e.code(), lk::LK_TIME_UNQUALIFIED);
    assert_eq!(ret_of(&md), None);
    let e = set_ret(
        &md,
        Some(ret(RetentionMode::Compliance, NOW_UPPER)),
        PUT_ONLY,
        true,
    )
    .unwrap_err();
    assert_eq!(e.code(), lk::LK_RETAIN_UNTIL_NOT_FUTURE);
    hold(&md, id_of(GEN_B), GEN_B, LegalHold::On).unwrap();
    set_ret(&md, Some(first), PUT_ONLY, true).unwrap();
    assert_eq!(ret_of(&md), Some(first));
    assert_eq!(hold_of(&md, id_of(GEN_B), GEN_B).unwrap(), LegalHold::On);
    for (r, authz) in [
        (
            Some(ret(RetentionMode::Compliance, NOW_UPPER + 1_000)),
            BYPASS,
        ),
        (
            Some(ret(RetentionMode::Governance, NOW_UPPER + 120_000)),
            BYPASS,
        ),
        (None, BYPASS),
    ] {
        let e = set_ret(&md, r, authz, true).unwrap_err();
        assert_eq!(e.code(), lk::LK_COMPLIANCE_IMMUTABLE, "{r:?}");
        assert_eq!(ret_of(&md), Some(first));
    }
    let longer = ret(RetentionMode::Compliance, NOW_UPPER + 120_000);
    set_ret(&md, Some(longer), PUT_ONLY, false).unwrap();
    assert_eq!(ret_of(&md), Some(longer));
    hold(&md, id_of(GEN_B), GEN_B, LegalHold::Off).unwrap();
    assert_eq!(
        ret_of(&md),
        Some(longer),
        "the hold's removal keeps the retention"
    );
    let e = delete_named(&md, id_of(GEN_B), GEN_B, Some(&Locking)).unwrap_err();
    assert_eq!(e.code(), lk::LK_COMPLIANCE_IMMUTABLE);
    assert_eq!(version_rows(&md, &ctx, GEN_B), (true, true, true));
}

/// DENY + ALLOW (INV-LK-24): weakening active GOVERNANCE needs both the bypass permission and the header: neither is
/// `LK_RETENTION_ACTIVE`, one is `LK_BYPASS_NOT_PERMITTED`, both shorten it and then remove it (field 64 removed
/// once nothing is left). Outside a lock-enabled bucket a retention is refused (`LK_OBJECT_LOCK_NOT_ENABLED`).
#[test]
fn governance_retention_weakens_only_with_permission_and_header() {
    let ctx = context();
    let md = Mem::default();
    versioned_key(&md, &ctx, &Locking, &[(GEN_B, 0x42)]);
    lock_enable(&md, &ctx);
    let g = ret(RetentionMode::Governance, NOW_UPPER + 60_000);
    set_ret(&md, Some(g), PUT_ONLY, true).unwrap();
    let shorter = ret(RetentionMode::Governance, NOW_UPPER + 1_000);
    let perm_only = RetentionAuthz {
        bypass_header: false,
        ..BYPASS
    };
    let header_only = RetentionAuthz {
        may_bypass_governance: false,
        ..BYPASS
    };
    let e = set_ret(&md, Some(shorter), PUT_ONLY, true).unwrap_err();
    assert_eq!(e.code(), lk::LK_RETENTION_ACTIVE);
    for a in [perm_only, header_only] {
        let e = set_ret(&md, Some(shorter), a, true).unwrap_err();
        assert_eq!(e.code(), lk::LK_BYPASS_NOT_PERMITTED);
    }
    assert_eq!(ret_of(&md), Some(g));
    set_ret(&md, Some(shorter), BYPASS, true).unwrap();
    assert_eq!(ret_of(&md), Some(shorter));
    set_ret(&md, None, BYPASS, true).unwrap();
    assert_eq!(ret_of(&md), None);
    let row = read::<ObjectVersion>(&md, &ctx, &version_key(GEN_B)).unwrap();
    assert!(row.record.provider_attachment.is_empty());
    seed_bucket(&md, &ctx, Versioning::Suspended);
    let e = set_ret(&md, Some(g), PUT_ONLY, true).unwrap_err();
    assert_eq!(e.code(), lk::LK_OBJECT_LOCK_NOT_ENABLED);
}

/// q79 C8c (nv-stx's SEAM-05 ruling (b)): a withdrawn given-up Complete wakes its upload's reclaim gate in the
/// withdrawal's own transaction: one `gc.handoff` `CompletionRemoved` naming the upload and the Complete's generation,
/// under the ID the caller minted, in both DELETE arms (the key DELETE and the blind withdraw-only DELETE). DENY: a
/// given-up PUT's withdrawal (no upload) emits no wake, and a settled commit (its marker exists) is not withdrawn and
/// wakes nothing.
#[test]
fn c8c_a_withdrawn_given_up_complete_wakes_its_uploads_gate_and_a_puts_withdrawal_wakes_nothing() {
    use nv_stx_metadata::outbox::EventClass;
    let upload = nv_stx_types::id::UploadId::from_bytes([0x5E; 16]).unwrap();
    let wake_id = OutboxEventId::from_bytes([0x5F; 16]).unwrap();
    let w = [given_up(0xE1, GEN_B), given_up(0xE2, 0x33)];
    let mut ids = ids_for(&w);
    ids[1].wake = Some((upload, wake_id));
    let want = Handoff::CompletionRemoved {
        bucket: bucket_ctx().bucket,
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
        generation: w[1].1,
        upload,
    };
    let wakes = |md: &Mem, ctx: &RequestContext| -> Vec<Handoff> {
        events_of(md, ctx, EventClass::GcHandoff)
            .into_iter()
            .filter_map(|(_, _, b)| Handoff::decode(&b))
            .filter(|h| matches!(h, Handoff::CompletionRemoved { .. }))
            .collect()
    };
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    // the key DELETE
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    block_on(delete_current(
        &md,
        &DeleteRequest {
            ctx: &ctx,
            bucket: bucket_ctx().bucket,
            key: &key,
            generation: generation(GEN_A),
            commit_id: CommitId::from_bytes(DELETE_COMMIT).unwrap(),
            handoff_event_id: OutboxEventId::from_bytes([0x26; 16]).unwrap(),
            removed_event_id: None,
            now_ns: 1_762_000_000_000_000_000,
            withdraw: &w,
            withdraw_ids: &ids,
            withdraw_chunks: &[],
            versioning: None,
            marker_generation: None,
            bypass_governance: false,
            metered: false,
            metering_event_id: None,
        },
    ))
    .unwrap();
    assert_eq!(
        wakes(&md, &ctx),
        vec![want.clone()],
        "key DELETE: one wake, the Complete's"
    );
    // a second DELETE re-listing the settled commits withdraws and wakes nothing more
    put(&md, &ctx, 0x37, 0x42);
    block_on(delete_current(
        &md,
        &DeleteRequest {
            ctx: &ctx,
            bucket: bucket_ctx().bucket,
            key: &key,
            generation: generation(0x37),
            commit_id: CommitId::from_bytes([0xD1; 16]).unwrap(),
            handoff_event_id: OutboxEventId::from_bytes([0x27; 16]).unwrap(),
            removed_event_id: None,
            now_ns: 1_762_000_000_000_000_001,
            withdraw: &w,
            withdraw_ids: &ids,
            withdraw_chunks: &[],
            versioning: None,
            marker_generation: None,
            bypass_governance: false,
            metered: false,
            metering_event_id: None,
        },
    ))
    .unwrap();
    assert_eq!(wakes(&md, &ctx).len(), 1, "a settled commit wakes nothing");
    // the blind DELETE
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let done = block_on(withdraw_given_up_only(
        &md,
        &WithdrawRequest {
            ctx: &ctx,
            bucket: bucket_ctx().bucket,
            key: &key,
            withdraw: &w,
            withdraw_ids: &ids,
            withdraw_chunks: &[],
            now_ns: 1_762_000_000_000_000_000,
        },
    ))
    .unwrap();
    assert_eq!(done.withdrawn, vec![w[0].0, w[1].0]);
    assert_eq!(
        wakes(&md, &ctx),
        vec![want],
        "blind DELETE: one wake, the Complete's"
    );
    // DENY: PUT withdrawals only
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    withdraw_only(&md, &ctx, bucket_ctx().bucket, &w).unwrap();
    assert!(
        wakes(&md, &ctx).is_empty(),
        "a PUT's withdrawal wakes nothing"
    );
}

/// S4.6 (SEAM-06 §3.14.2; the XO's both halves), security-relevant: DELETE ?versionId of a retained version.
/// DENY: GOVERNANCE without the bypass is `LK_RETENTION_ACTIVE`; GOVERNANCE beside a legal hold ON is
/// `LK_LEGAL_HOLD_ACTIVE` even with the bypass; COMPLIANCE is `LK_COMPLIANCE_IMMUTABLE` even with the bypass; each with
/// every row of the version kept. ALLOW: with the bypass (the verified token's `RETENTION_BYPASS`), the GOVERNANCE
/// version is removed, before its retain-until date.
#[test]
fn a_governance_version_is_removed_only_with_the_bypass_and_compliance_never() {
    let ctx = context();
    let md = Mem::default();
    versioned_key(&md, &ctx, &Locking, &[(GEN_B, 0x42)]);
    lock_enable(&md, &ctx);
    let g = ret(RetentionMode::Governance, NOW_UPPER + 60_000);
    set_ret(&md, Some(g), PUT_ONLY, true).unwrap();
    let e = delete_named_by(&md, id_of(GEN_B), GEN_B, Some(&Locking), false).unwrap_err();
    assert_eq!(e.code(), lk::LK_RETENTION_ACTIVE);
    assert_eq!(version_rows(&md, &ctx, GEN_B), (true, true, true));
    hold(&md, id_of(GEN_B), GEN_B, LegalHold::On).unwrap();
    let e = delete_named_by(&md, id_of(GEN_B), GEN_B, Some(&Locking), true).unwrap_err();
    assert_eq!(
        e.code(),
        lk::LK_LEGAL_HOLD_ACTIVE,
        "the bypass never lifts a hold"
    );
    assert_eq!(version_rows(&md, &ctx, GEN_B), (true, true, true));
    hold(&md, id_of(GEN_B), GEN_B, LegalHold::Off).unwrap();
    assert_eq!(ret_of(&md), Some(g), "the retention stands");
    delete_named_by(&md, id_of(GEN_B), GEN_B, Some(&Locking), true).unwrap();
    assert_eq!(version_rows(&md, &ctx, GEN_B), (false, false, false));
    // COMPLIANCE: nobody, bypass or not
    let md = Mem::default();
    versioned_key(&md, &ctx, &Locking, &[(GEN_B, 0x42)]);
    lock_enable(&md, &ctx);
    let c = ret(RetentionMode::Compliance, NOW_UPPER + 60_000);
    set_ret(&md, Some(c), PUT_ONLY, true).unwrap();
    for bypass in [false, true] {
        let e = delete_named_by(&md, id_of(GEN_B), GEN_B, Some(&Locking), bypass).unwrap_err();
        assert_eq!(e.code(), lk::LK_COMPLIANCE_IMMUTABLE, "bypass {bypass}");
        assert_eq!(version_rows(&md, &ctx, GEN_B), (true, true, true));
    }
}

// ---------------------------------------------------------------- S4.25 task 2: a job's proposed version delete

use crate::pipeline::versioning::QualifiedTime;

/// A job's rows as the delete transaction admits them: its own refusal (`None`: admitted) and whether the bucket
/// policy its rights decision bound is still the bucket's.
#[derive(Debug)]
struct TestJob {
    refuse: Option<nv_stx_errors::ErrorCode>,
    policy_current: bool,
}

const HELD: TestJob = TestJob {
    refuse: None,
    policy_current: true,
};

impl DeleteJob for TestJob {
    fn key(&self) -> nv_stx_metadata::authority::JobKey {
        nv_stx_metadata::authority::JobKey {
            job: nv_stx_types::id::JobId::from_bytes([0x5A; 16]).unwrap(),
        }
    }
    fn grant(&self) -> nv_stx_metadata::authority::DestinationGrantKey {
        nv_stx_metadata::authority::DestinationGrantKey {
            grant: nv_stx_types::id::DestinationGrantId::from_bytes([0x5B; 16]).unwrap(),
        }
    }
    fn admit(
        &self,
        _row: Option<&nv_stx_metadata::records::job::Job>,
        _grant: Option<&nv_stx_metadata::records::destination_grant::DestinationGrant>,
    ) -> Result<Option<nv_stx_metadata::records::job::Job>, NvStxError> {
        match self.refuse {
            None => Ok(None),
            Some(c) => Err(NvStxError::builder(c).build()),
        }
    }
    fn admit_bucket(&self, _bucket: &BucketRecord) -> Result<(), NvStxError> {
        if self.policy_current {
            Ok(())
        } else {
            Err(NvStxError::builder(io::IO_PUBLISH_CONFLICT).build())
        }
    }
}

/// A job's proposed delete of generation `g` named by `selector`, with `job`'s rows and retention time `now`.
fn job_delete(
    md: &Mem,
    selector: PublicVersionSelector,
    g: u8,
    versioning: Option<&dyn VersionPolicy>,
    job: &dyn DeleteJob,
    now: Option<QualifiedTime>,
) -> Result<DeleteOutcome, NvStxError> {
    let ctx = crate::pipeline::publication::tests::context_naming(selector);
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    block_on(delete_job_version(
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
            marker_generation: None,
            bypass_governance: false,
            withdraw: &[],
            withdraw_ids: &[],
            withdraw_chunks: &[],
            metered: false,
            metering_event_id: None,
        },
        JobDelete {
            job,
            retention_now: now,
        },
    ))
}

fn at(lower_ms: i64, upper_ms: i64) -> Option<QualifiedTime> {
    Some(QualifiedTime {
        lower_ms: u64::try_from(lower_ms).unwrap(),
        upper_ms: u64::try_from(upper_ms).unwrap(),
    })
}

/// S4.25 task 2, the version-current recheck. DENY: a proposal for a version that is no longer the key's current one
/// (B was written over A since the job resolved A) is `IO_PRECONDITION_FAILED`, and every row of A stays. ALLOW: the
/// current version B is deleted, and A becomes current again. A context naming no version is internal.
#[test]
fn s425_a_job_deletes_only_the_version_still_current() {
    let p = Aws { attachment: false };
    let ctx = context();
    let md = Mem::default();
    versioned_key(&md, &ctx, &p, &[(GEN_B, 0x42)]);
    let e = job_delete(
        &md,
        PublicVersionSelector::Null,
        GEN_A,
        Some(&p),
        &HELD,
        None,
    )
    .unwrap_err();
    assert_eq!(e.code(), io::IO_PRECONDITION_FAILED);
    assert_eq!(version_rows(&md, &ctx, GEN_A), (true, true, true));
    assert_eq!(version_rows(&md, &ctx, GEN_B), (true, true, true));
    let e = job_delete(
        &md,
        PublicVersionSelector::Current,
        GEN_B,
        Some(&p),
        &HELD,
        None,
    )
    .unwrap_err();
    assert_eq!(
        e.code(),
        err::ERR_INTERNAL,
        "a job names the version, never Current"
    );
    assert_eq!(version_rows(&md, &ctx, GEN_B), (true, true, true));
    let o = job_delete(&md, id_of(GEN_B), GEN_B, Some(&p), &HELD, None).unwrap();
    assert_eq!(o.generation, generation(GEN_B));
    assert_eq!(version_rows(&md, &ctx, GEN_B), (false, false, false));
    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap();
    assert_eq!(head.record.current, vec![GEN_A; 16]);
    // a replay of the applied proposal finds nothing to delete
    let e = job_delete(&md, id_of(GEN_B), GEN_B, Some(&p), &HELD, None).unwrap_err();
    assert_eq!(e.code(), io::IO_NOT_FOUND);
}

/// S4.25 task 2: in an unversioned bucket the current object is the key's null version: ALLOW deletes it.
#[test]
fn s425_a_job_deletes_an_unversioned_current_object() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    job_delete(&md, PublicVersionSelector::Null, GEN_A, None, &HELD, None).unwrap();
    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap();
    assert!(head.record.current.is_empty());
}

/// [`TestJob`] (admitted) whose binding lives in the delete's bucket, so the delete rechecks its generation.
#[derive(Debug)]
struct BoundDeleteJob;

impl DeleteJob for BoundDeleteJob {
    fn key(&self) -> nv_stx_metadata::authority::JobKey {
        HELD.key()
    }
    fn grant(&self) -> nv_stx_metadata::authority::DestinationGrantKey {
        HELD.grant()
    }
    fn admit(
        &self,
        row: Option<&nv_stx_metadata::records::job::Job>,
        grant: Option<&nv_stx_metadata::records::destination_grant::DestinationGrant>,
    ) -> Result<Option<nv_stx_metadata::records::job::Job>, NvStxError> {
        HELD.admit(row, grant)
    }
    fn admit_bucket(&self, bucket: &BucketRecord) -> Result<(), NvStxError> {
        HELD.admit_bucket(bucket)
    }
    fn binding_bucket(&self) -> Option<nv_stx_types::id::BucketId> {
        Some(bucket_ctx().bucket)
    }
}

/// S3.9 (CT-EXT-38), propose_delete: a job started under binding generation 1. DENY: once the binding is disabled with
/// cancel (generation 2, mode cancel), the stale job's proposed delete is refused `EXT_LEASE_FENCED` and every row is
/// byte-exact. ALLOW: under its live generation the same proposal deletes the object.
#[test]
fn s39_a_stale_jobs_delete_is_fenced_once_its_binding_is_cancelled() {
    use crate::pipeline::publication::tests::{
        binding_at, bound_job_row, seed_binding, seed_record,
    };
    use nv_stx_metadata::records::plugin_binding::{DesiredState, DisableMode, EffectiveState};
    let job = |md: &Mem, ctx: &RequestContext| {
        let mut j = bound_job_row(1);
        j.job_id = vec![0x5A; 16];
        seed_record(md, ctx, &HELD.key(), &j);
    };
    let ctx = context();
    let b = bucket_ctx().bucket;
    // DENY
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    job(&md, &ctx);
    seed_binding(
        &md,
        &ctx,
        &binding_at(
            b,
            2,
            DesiredState::Disabled,
            DisableMode::Cancel,
            EffectiveState::Disabled,
        ),
    );
    let before = md.0.lock().unwrap().rows.clone();
    let e = job_delete(
        &md,
        PublicVersionSelector::Null,
        GEN_A,
        None,
        &BoundDeleteJob,
        None,
    )
    .unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::ext::EXT_LEASE_FENCED, "{e:?}");
    assert!(
        md.0.lock().unwrap().rows == before,
        "the fenced delete changed no row"
    );
    // ALLOW
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    job(&md, &ctx);
    seed_binding(
        &md,
        &ctx,
        &binding_at(
            b,
            1,
            DesiredState::Enabled,
            DisableMode::Unspecified,
            EffectiveState::Active,
        ),
    );
    job_delete(
        &md,
        PublicVersionSelector::Null,
        GEN_A,
        None,
        &BoundDeleteJob,
        None,
    )
    .unwrap();
    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap();
    assert!(head.record.current.is_empty());
}

/// S4.25 task 2, HARD RULE (XO, 23 Nov 2026): a job's delete targets its event's own version, the same generation at
/// every redelivery. ALLOW: the first delivery deletes it. DENY: after that delete committed and a client wrote the key
/// again, the redelivered proposal deletes nothing: every row, the client's object included, is byte-exact.
#[test]
fn s425_a_redelivered_delete_never_reaches_a_clients_later_write() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    job_delete(&md, PublicVersionSelector::Null, GEN_A, None, &HELD, None).unwrap();
    put(&md, &ctx, GEN_B, 0x42);
    let before = md.0.lock().unwrap().rows.clone();
    let e = job_delete(&md, PublicVersionSelector::Null, GEN_A, None, &HELD, None).unwrap_err();
    assert!(
        [io::IO_NOT_FOUND, io::IO_PRECONDITION_FAILED].contains(&e.code()),
        "{}",
        e.code()
    );
    assert!(
        md.0.lock().unwrap().rows == before,
        "the redelivery changed no row"
    );
    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap();
    assert_eq!(
        head.record.current,
        vec![GEN_B; 16],
        "the client's object stays current"
    );
}

/// S4.25 task 2, the legal-hold recheck (SEAM-06 INV-LK-25). DENY: a hold ON refuses the job's delete
/// (`LK_LEGAL_HOLD_ACTIVE`), even at a qualified time; every row stays. ALLOW: with the hold OFF the same proposal
/// deletes the version.
#[test]
fn s425_a_legal_hold_refuses_a_jobs_delete_until_it_is_off() {
    let ctx = context();
    let md = Mem::default();
    versioned_key(&md, &ctx, &Locking, &[(GEN_B, 0x42)]);
    lock_enable(&md, &ctx);
    hold(&md, id_of(GEN_B), GEN_B, LegalHold::On).unwrap();
    let now = at(NOW_UPPER, NOW_UPPER + 10);
    let e = job_delete(&md, id_of(GEN_B), GEN_B, Some(&Locking), &HELD, now).unwrap_err();
    assert_eq!(e.code(), lk::LK_LEGAL_HOLD_ACTIVE);
    assert_eq!(version_rows(&md, &ctx, GEN_B), (true, true, true));
    hold(&md, id_of(GEN_B), GEN_B, LegalHold::Off).unwrap();
    job_delete(&md, id_of(GEN_B), GEN_B, Some(&Locking), &HELD, now).unwrap();
    assert_eq!(version_rows(&md, &ctx, GEN_B), (false, false, false));
}

/// S4.25 task 2, the retention recheck (HARD RULE: never early). DENY: with no qualified time a retention cannot be
/// judged (`LK_TIME_UNQUALIFIED`, a deferral); before its retain-until instant GOVERNANCE is `LK_RETENTION_ACTIVE`
/// (a job never bypasses) and COMPLIANCE `LK_COMPLIANCE_IMMUTABLE`; a window whose upper bound is past the instant but
/// whose lower bound is not is still early. Every row stays each time. ALLOW: once the window's lower bound has reached
/// the instant, the version is deleted.
#[test]
fn s425_a_retention_refuses_a_jobs_delete_until_it_is_definitely_past() {
    for mode in [RetentionMode::Governance, RetentionMode::Compliance] {
        let ctx = context();
        let md = Mem::default();
        versioned_key(&md, &ctx, &Locking, &[(GEN_B, 0x42)]);
        lock_enable(&md, &ctx);
        let until = NOW_UPPER + 60_000;
        set_ret(&md, Some(ret(mode, until)), PUT_ONLY, true).unwrap();
        let active = match mode {
            RetentionMode::Governance => lk::LK_RETENTION_ACTIVE,
            RetentionMode::Compliance => lk::LK_COMPLIANCE_IMMUTABLE,
        };
        for (now, want) in [
            (None, lk::LK_TIME_UNQUALIFIED),
            (at(NOW_UPPER, NOW_UPPER + 10), active),
            (at(until - 1, until + 1_000), active),
        ] {
            let e = job_delete(&md, id_of(GEN_B), GEN_B, Some(&Locking), &HELD, now).unwrap_err();
            assert_eq!(e.code(), want, "{mode:?} at {now:?}");
            assert_eq!(version_rows(&md, &ctx, GEN_B), (true, true, true));
        }
        job_delete(
            &md,
            id_of(GEN_B),
            GEN_B,
            Some(&Locking),
            &HELD,
            at(until, until + 10),
        )
        .unwrap();
        assert_eq!(
            version_rows(&md, &ctx, GEN_B),
            (false, false, false),
            "{mode:?}"
        );
    }
}

/// S4.25 task 2, the job fence and grant rechecks (SEAM-16 INV-EXT-33, SEAM-14 INV-AUZ-36), and the bucket policy the
/// rights decision bound (SEAM-05 G2). DENY: the job's refusal of its rows (a moved fence, a grant that does not
/// cover) or a moved bucket policy refuses the delete with that refusal, and the version stays. ALLOW: admitted rows
/// delete it.
#[test]
fn s425_a_jobs_delete_is_admitted_on_its_rows_in_the_transaction() {
    let p = Aws { attachment: false };
    let ctx = context();
    let md = Mem::default();
    versioned_key(&md, &ctx, &p, &[(GEN_B, 0x42)]);
    for (job, want) in [
        (
            TestJob {
                refuse: Some(nv_stx_errors::md::MD_LEASE_FENCED),
                policy_current: true,
            },
            nv_stx_errors::md::MD_LEASE_FENCED,
        ),
        (
            TestJob {
                refuse: Some(nv_stx_errors::ext::EXT_CAPABILITY_DENIED),
                policy_current: true,
            },
            nv_stx_errors::ext::EXT_CAPABILITY_DENIED,
        ),
        (
            TestJob {
                refuse: None,
                policy_current: false,
            },
            io::IO_PUBLISH_CONFLICT,
        ),
    ] {
        let e = job_delete(&md, id_of(GEN_B), GEN_B, Some(&p), &job, None).unwrap_err();
        assert_eq!(e.code(), want);
        assert_eq!(version_rows(&md, &ctx, GEN_B), (true, true, true));
    }
    job_delete(&md, id_of(GEN_B), GEN_B, Some(&p), &HELD, None).unwrap();
    assert_eq!(version_rows(&md, &ctx, GEN_B), (false, false, false));
}

/// S4.25 task 2, the namespace epoch recheck (SEAM-06; the delete's fenced bucket read). DENY: a fence moved to
/// another epoch refuses the job's delete (`LK_NAMESPACE_EPOCH_STALE`, which the sink defers) and the object stays.
/// ALLOW: at the context's epoch it is deleted.
#[test]
fn s425_a_jobs_delete_is_fenced_by_the_namespace_epoch() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    seed_fence(&md, &ctx, &NamespaceFence::active(1));
    put(&md, &ctx, GEN_A, 0x41);
    seed_fence(&md, &ctx, &NamespaceFence::active(2));
    let e = job_delete(&md, PublicVersionSelector::Null, GEN_A, None, &HELD, None).unwrap_err();
    assert_eq!(e.code(), lk::LK_NAMESPACE_EPOCH_STALE);
    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap();
    assert_eq!(head.record.current, vec![GEN_A; 16], "the object stays");
    seed_fence(&md, &ctx, &NamespaceFence::active(1));
    job_delete(&md, PublicVersionSelector::Null, GEN_A, None, &HELD, None).unwrap();
    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap();
    assert!(head.record.current.is_empty());
}

// ---------------------------------------------------------------- S4.25 sweep: the job's delete cursor (Job field 22)

const SWEEP_JOB: [u8; 16] = [0x5A; 16];

/// A job whose admit is the real fence and cursor rule ([`admit_delete_job_row`]) at `fence` for the proposal's key.
#[derive(Debug)]
struct CursorJob {
    fence: u64,
}

impl DeleteJob for CursorJob {
    fn key(&self) -> nv_stx_metadata::authority::JobKey {
        nv_stx_metadata::authority::JobKey {
            job: nv_stx_types::id::JobId::from_bytes(SWEEP_JOB).unwrap(),
        }
    }
    fn grant(&self) -> nv_stx_metadata::authority::DestinationGrantKey {
        nv_stx_metadata::authority::DestinationGrantKey {
            grant: nv_stx_types::id::DestinationGrantId::from_bytes([0x5B; 16]).unwrap(),
        }
    }
    fn admit(
        &self,
        row: Option<&nv_stx_metadata::records::job::Job>,
        _grant: Option<&nv_stx_metadata::records::destination_grant::DestinationGrant>,
    ) -> Result<Option<nv_stx_metadata::records::job::Job>, NvStxError> {
        match admit_delete_job_row(row, self.fence, KEY) {
            Ok(next) => Ok(Some(next)),
            Err(DeleteJobRowRefusal::Fenced) => {
                Err(NvStxError::builder(nv_stx_errors::md::MD_LEASE_FENCED).build())
            }
            Err(DeleteJobRowRefusal::Behind) => Err(NvStxError::builder(io::IO_NOT_FOUND).build()),
        }
    }
    fn admit_bucket(&self, _bucket: &BucketRecord) -> Result<(), NvStxError> {
        Ok(())
    }
}

/// Seeds the sweep job's row: running at `fence`, with delete cursor `cursor`.
fn seed_sweep_job(md: &Mem, ctx: &RequestContext, fence: u64, cursor: &[u8]) {
    use nv_stx_metadata::records::job::{JOB_KIND_HOOK_DELIVERY, Job, JobState};
    let row = Job {
        job_id: SWEEP_JOB.to_vec(),
        kind: JOB_KIND_HOOK_DELIVERY,
        hook: "job.requested".into(),
        state: u32::from(JobState::Running.code()),
        fence,
        lease_holder: vec![0xA1; 16],
        input_order: 1,
        delete_cursor: cursor.to_vec(),
        ..Job::default()
    };
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    let key = CursorJob { fence }.key().encode(&scope).unwrap();
    let mut body = Vec::new();
    row.encode_body(&mut body).unwrap();
    md.0.lock().unwrap().rows.insert(key, (body, 1));
}

fn sweep_cursor(md: &Mem, ctx: &RequestContext) -> Vec<u8> {
    read::<nv_stx_metadata::records::job::Job>(md, ctx, &CursorJob { fence: 0 }.key())
        .unwrap()
        .record
        .delete_cursor
}

/// A sweep job's delete of KEY's generation `g` (the null version, as an unversioned bucket's) under `job`.
fn sweep_delete(md: &Mem, g: u8, job: &CursorJob) -> Result<DeleteOutcome, NvStxError> {
    let ctx = crate::pipeline::publication::tests::context_naming(PublicVersionSelector::Null);
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    block_on(delete_job_version(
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
            versioning: None,
            marker_generation: None,
            bypass_governance: false,
            withdraw: &[],
            withdraw_ids: &[],
            withdraw_chunks: &[],
            metered: false,
            metering_event_id: None,
        },
        JobDelete {
            job,
            retention_now: None,
        },
    ))
}

/// S4.25 sweep, Job field 22 (strictly ascending deletes). ALLOW: after a partial sweep whose cursor is a lower key,
/// the next key above the cursor is deleted and the cursor moves to it, written in the delete's own transaction. DENY:
/// a redelivery that scans again and proposes that key at a client's later write (the re-scan's generation) deletes
/// nothing: every row, the client's object and the job row included, is byte-exact.
#[test]
fn s425_sweep_a_redelivery_never_deletes_at_or_below_the_jobs_cursor() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    seed_sweep_job(&md, &ctx, 3, b"a");
    sweep_delete(&md, GEN_A, &CursorJob { fence: 3 }).unwrap();
    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap();
    assert!(
        head.record.current.is_empty(),
        "the key above the cursor is deleted"
    );
    assert_eq!(
        sweep_cursor(&md, &ctx),
        KEY.to_vec(),
        "the cursor moved with it"
    );
    put(&md, &ctx, GEN_B, 0x42);
    let before = md.0.lock().unwrap().rows.clone();
    let e = sweep_delete(&md, GEN_B, &CursorJob { fence: 3 }).unwrap_err();
    assert_eq!(e.code(), io::IO_NOT_FOUND);
    assert!(
        md.0.lock().unwrap().rows == before,
        "the redelivery changed no row"
    );
    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap();
    assert_eq!(
        head.record.current,
        vec![GEN_B; 16],
        "the client's object stays"
    );
}

/// S4.25 sweep, Job field 22 under the fence (SEAM-16 INV-EXT-33). DENY: a holder at a stale fence deletes nothing and
/// never writes the cursor; a delete that fails (the served generation is no longer current: a client's write since
/// the page) writes no cursor either. ALLOW: the lease's own fence deletes the current version and writes the cursor.
#[test]
fn s425_sweep_a_stale_fence_or_a_failed_delete_never_writes_the_cursor() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    seed_sweep_job(&md, &ctx, 3, b"");
    let before = md.0.lock().unwrap().rows.clone();
    let e = sweep_delete(&md, GEN_A, &CursorJob { fence: 2 }).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::md::MD_LEASE_FENCED);
    assert!(
        md.0.lock().unwrap().rows == before,
        "a stale fence wrote nothing"
    );
    put(&md, &ctx, GEN_B, 0x42);
    let before = md.0.lock().unwrap().rows.clone();
    let e = sweep_delete(&md, GEN_A, &CursorJob { fence: 3 }).unwrap_err();
    assert!(
        [io::IO_NOT_FOUND, io::IO_PRECONDITION_FAILED].contains(&e.code()),
        "{}",
        e.code()
    );
    assert!(
        md.0.lock().unwrap().rows == before,
        "a failed delete wrote nothing"
    );
    assert!(sweep_cursor(&md, &ctx).is_empty());
    sweep_delete(&md, GEN_B, &CursorJob { fence: 3 }).unwrap();
    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap();
    assert!(head.record.current.is_empty());
    assert_eq!(sweep_cursor(&md, &ctx), KEY.to_vec());
}

/// S4.25 sweep, the pure rule. DENY: a key equal to or below the cursor is `Behind`; no row, another fence or an ended
/// job is `Fenced`. ALLOW: a key above the cursor (or any key with no cursor) returns the row with that key as its
/// cursor and every other field kept.
#[test]
fn s425_sweep_the_cursor_rule_is_strictly_ascending_under_the_fence() {
    use nv_stx_metadata::records::job::{Job, JobState};
    let row = |state: JobState, fence: u64, cursor: &[u8]| Job {
        job_id: SWEEP_JOB.to_vec(),
        state: u32::from(state.code()),
        fence,
        output_generation: vec![0x6E; 16],
        delete_cursor: cursor.to_vec(),
        ..Job::default()
    };
    let r = row(JobState::Running, 3, b"m");
    for k in [&b"m"[..], &b"a"[..], &b"l\xff"[..]] {
        assert_eq!(
            admit_delete_job_row(Some(&r), 3, k),
            Err(DeleteJobRowRefusal::Behind),
            "{k:?}"
        );
    }
    for (r, why) in [
        (None, "no row"),
        (Some(row(JobState::Running, 4, b"")), "another fence"),
        (Some(row(JobState::Succeeded, 3, b"")), "ended"),
    ] {
        assert_eq!(
            admit_delete_job_row(r.as_ref(), 3, b"z"),
            Err(DeleteJobRowRefusal::Fenced),
            "{why}"
        );
    }
    let next = admit_delete_job_row(Some(&r), 3, b"m\0").unwrap();
    assert_eq!(next.delete_cursor, b"m\0".to_vec());
    assert_eq!(next.output_generation, r.output_generation);
    let fresh = row(JobState::Leased, 3, b"");
    assert_eq!(
        admit_delete_job_row(Some(&fresh), 3, b"a")
            .unwrap()
            .delete_cursor,
        b"a".to_vec()
    );
}

/// q193 (b): group DELETE transactions.
#[path = "delete_group_tests.rs"]
mod group;
