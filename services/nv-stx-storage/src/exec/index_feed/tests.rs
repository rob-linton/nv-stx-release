//! The built-in index consumer's run loop (content type and, S4.2 (h), size) over the audit sealer's in-memory metadata double (test-only, never
//! integration evidence; the real-TiKV half is the bed). T-b of the XO's ruling: before the consumer runs, the bucket's
//! definition is absent or its watermark is behind the partition head; after `run_once` the IndexEntry exists with the
//! right key and generation and the watermark equals the partition's last commit order; a second run writes nothing.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_metadata::authority::ObjectHeadKey;
use nv_stx_metadata::authority::{FAMILY_INDEX_ENTRY, OutboxEventKey, Record, ambiguous_commit};
use nv_stx_metadata::key::read_header;
use nv_stx_metadata::records::index::{SYSTEM_FIELD_SIZE, VALUE_TYPE_U64};
use nv_stx_metadata::records::outbox::OutboxEvent;
use nv_stx_metadata::records::publication::{
    HeadSummary, ManifestRootRef, ObjectHead, Representation,
};
use nv_stx_types::id::{CommitId, InternalGenerationId};
use nv_stx_types::name::ObjectKey;

use super::*;
use crate::exec::audit_sealer::run_tests::{Mem, block_on, bucket, ctx, scope};

const P: u16 = 11;

/// An outbox event of `class` at `order` of partition `p` carrying `data`, as `emit_all` writes it.
fn emitted(mem: &Mem, p: u16, order: u64, class: EventClass, data: Vec<u8>) {
    let mut id = [0x40; 16];
    id[8..].copy_from_slice(&order.to_be_bytes());
    let id = OutboxEventId::from_bytes(id).unwrap();
    let k = OutboxEventKey {
        partition: p,
        commit_order: order,
        event: id,
    };
    let e = OutboxEvent {
        id: id.as_bytes().to_vec(),
        r#type: event_type(class),
        time_ns: 1,
        partition: u32::from(p),
        commit_order: order,
        commit_id: Vec::new(),
        policy_generation: 1,
        trace_id: Vec::new(),
        data,
    };
    mem.outbox.lock().unwrap().insert((p, order), (k, e));
}

fn generation(n: u8) -> InternalGenerationId {
    InternalGenerationId::from_bytes([n; 16]).unwrap()
}

fn key(k: &[u8]) -> ObjectKey {
    ObjectKey::from_wire_bytes(k).unwrap()
}

/// The `object.committed` payload of `k` at generation `g`.
fn committed(k: &[u8], g: u8) -> Vec<u8> {
    Committed {
        bucket: bucket(),
        key: key(k),
        generation: generation(g),
        commit_id: CommitId::from_bytes([g.wrapping_add(1); 16]).unwrap(),
        version_seq: 1,
        length: 5,
    }
    .encode()
    .unwrap()
}

/// Stores the ObjectVersion of `k` at generation `g` with `content_type`, as its publication committed it.
fn version(mem: &Mem, c: &RequestContext, k: &[u8], g: u8, content_type: &[u8]) {
    version_sized(mem, c, k, g, content_type, 5);
}

/// [`version`] with a logical length of `len` bytes (the size index's value).
fn version_sized(mem: &Mem, c: &RequestContext, k: &[u8], g: u8, content_type: &[u8], len: u64) {
    let v = ObjectVersion {
        generation: generation(g).as_bytes().to_vec(),
        version_seq: 1,
        public_version: 2,
        kind: EntryKind::Object as i32,
        commit_id: vec![g.wrapping_add(1); 16],
        committed_at_ns: 1,
        logical_length: len,
        etag: b"\"e\"".to_vec(),
        checksums: vec![],
        content_type: content_type.to_vec(),
        system_metadata: vec![],
        user_metadata: vec![],
        manifest_root: Some(ManifestRootRef {
            manifest_id: vec![0x34; 16],
            page_count: 1,
            root_digest: vec![0x35; 32],
            page_format_version: 1,
        }),
        representation: Some(Representation {
            encryption_profile: vec![0x36; 16],
            pipeline_digest_alg: 1,
            pipeline_digest: vec![0x37; 32],
            record_format_version: 1,
        }),
        policy_generation: 4,
        pipeline_generation: 0,
        placement_generation: 0,
        binding_set_generation: 0,
        owner_principal: vec![6; 16],
        payload_sha256: vec![],
        inline_payload: vec![],
        provider_attachment: vec![],
    };
    let vk = ObjectVersionKey {
        bucket: bucket(),
        key: key(k),
        generation: generation(g),
    };
    let mut body = Vec::new();
    v.encode_body(&mut body).unwrap();
    mem.rows
        .lock()
        .unwrap()
        .insert(vk.encode(&scope(c)).unwrap(), (1, body));
}

/// Stores the ObjectHead of `k` naming generation `g` of `kind` as its current version.
fn head(mem: &Mem, c: &RequestContext, k: &[u8], g: u8, kind: EntryKind) {
    let object = kind == EntryKind::Object;
    let h = ObjectHead {
        current: generation(g).as_bytes().to_vec(),
        current_kind: kind as i32,
        last_version_seq: 1,
        manifest_root: object.then(|| ManifestRootRef {
            manifest_id: vec![0x34; 16],
            page_count: 1,
            root_digest: vec![0x35; 32],
            page_format_version: 1,
        }),
        summary: Some(HeadSummary {
            logical_length: if object { 5 } else { 0 },
            etag: if object { b"\"e\"".to_vec() } else { vec![] },
            last_modified_ns: 1,
            storage_class: 0,
        }),
        head_revision: 1,
        last_commit_id: vec![g.wrapping_add(1); 16],
        ..Default::default()
    };
    let hk = ObjectHeadKey {
        bucket: bucket(),
        key: key(k),
    };
    let mut body = Vec::new();
    h.encode_body(&mut body).unwrap();
    mem.rows
        .lock()
        .unwrap()
        .insert(hk.encode(&scope(c)).unwrap(), (1, body));
}

fn entry_key(content_type: &str, k: &[u8], g: u8) -> IndexEntryKey {
    IndexEntryKey {
        bucket: bucket(),
        field_id: FIELD_CONTENT_TYPE,
        value: IndexValue::Str(content_type.into()),
        key: key(k),
        generation: generation(g),
    }
}

/// The size index's entry of `k` at generation `g` with logical length `len`.
fn size_entry(len: u64, k: &[u8], g: u8) -> IndexEntryKey {
    IndexEntryKey {
        bucket: bucket(),
        field_id: FIELD_SIZE,
        value: IndexValue::U64(len),
        key: key(k),
        generation: generation(g),
    }
}

fn definition(mem: &Mem, c: &RequestContext) -> Option<IndexDefinition> {
    definition_of(mem, c, FIELD_CONTENT_TYPE)
}

/// The bucket's built-in definition of field `field_id`.
fn definition_of(mem: &Mem, c: &RequestContext, field_id: u32) -> Option<IndexDefinition> {
    mem.get::<IndexDefinition>(
        &scope(c),
        &IndexDefinitionKey {
            bucket: bucket(),
            field_id,
        },
    )
}

/// The watermark's frontier entry for partition `p` (`None`: no definition).
fn watermark(mem: &Mem, c: &RequestContext, p: u16) -> Option<u64> {
    definition(mem, c).map(|d| d.watermark.unwrap().frontier[usize::from(p)])
}

fn acked(mem: &Mem, c: &RequestContext) -> u64 {
    mem.get::<OutboxConsumer>(
        &scope(c),
        &OutboxConsumerKey {
            consumer_id: CONSUMER.into(),
            partition: P,
        },
    )
    .map_or(0, |r| r.acked_order)
}

/// Every stored IndexEntry `0x50` key.
fn entry_rows(mem: &Mem) -> Vec<Vec<u8>> {
    mem.rows
        .lock()
        .unwrap()
        .keys()
        .filter(|k| read_header(k).unwrap().0.record_family == FAMILY_INDEX_ENTRY)
        .cloned()
        .collect()
}

/// T-b: behind before the consumer runs, caught up after; idempotent on a second run.
#[test]
fn s42d_the_watermark_is_behind_until_the_consumer_runs_then_names_the_partition_head() {
    let (mem, c) = (Mem::default(), ctx());
    // a PUT of k1 (text/plain): its audit event, then its object.committed event at the next order
    version(&mem, &c, b"k1", 0x21, b"text/plain");
    emitted(&mem, P, 1, EventClass::AuditRequired, vec![1; 8]);
    emitted(
        &mem,
        P,
        2,
        EventClass::ObjectCommitted,
        committed(b"k1", 0x21),
    );
    let f = IndexFeed::default();
    // before the consumer runs: no definition, no entry
    assert!(definition(&mem, &c).is_none());
    assert!(entry_rows(&mem).is_empty());
    f.committed(&c, bucket(), P);
    let run = block_on(f.run_once(&mem));
    assert_eq!((run.indexed, run.pages, run.failed), (1, 1, 0));
    // the entry under (bucket, content_type, "text/plain", k1, generation)
    assert!(
        mem.get::<IndexEntry>(&scope(&c), &entry_key("text/plain", b"k1", 0x21))
            .is_some()
    );
    assert_eq!(
        entry_rows(&mem),
        vec![
            entry_key("text/plain", b"k1", 0x21)
                .encode(&scope(&c))
                .unwrap()
        ]
    );
    // the built-in definition, Building (never Ready on first sight: INV-MD-28), async, its watermark at the
    // partition's last commit order, every other at 0
    let d = definition(&mem, &c).unwrap();
    assert_eq!(d.index_state().unwrap(), IndexState::Building);
    assert!(!d.required);
    let w = d.watermark.unwrap();
    assert_eq!(w.snapshot_ts, 1);
    assert_eq!(w.frontier.len(), usize::from(PARTITIONS));
    assert_eq!(w.frontier[usize::from(P)], 2);
    assert_eq!(w.frontier.iter().filter(|o| **o != 0).count(), 1);
    assert_eq!(acked(&mem, &c), 2);
    // a second run (noted again, nothing new): no commit, nothing written
    let rows_before = mem.rows.lock().unwrap().clone();
    let _ = mem.counts();
    f.committed(&c, bucket(), P);
    assert_eq!(block_on(f.run_once(&mem)), IndexRun::default());
    assert_eq!(mem.counts().1, 0, "no commit");
    assert_eq!(*mem.rows.lock().unwrap(), rows_before);
    // a later PUT (k2, image/png): the watermark is behind the head until the consumer runs, then catches up
    version(&mem, &c, b"k2", 0x22, b"image/png");
    emitted(&mem, P, 3, EventClass::AuditRequired, vec![2; 8]);
    emitted(
        &mem,
        P,
        4,
        EventClass::ObjectCommitted,
        committed(b"k2", 0x22),
    );
    assert_eq!(watermark(&mem, &c, P), Some(2), "behind the head (4)");
    f.committed(&c, bucket(), P);
    assert_eq!(block_on(f.run_once(&mem)).indexed, 1);
    assert_eq!(watermark(&mem, &c, P), Some(4));
    assert!(
        mem.get::<IndexEntry>(&scope(&c), &entry_key("image/png", b"k2", 0x22))
            .is_some()
    );
    assert_eq!(entry_rows(&mem).len(), 2);
    assert_eq!(acked(&mem, &c), 4);
}

/// A version without a content type, a gone version and an undecodable payload advance the cursor and the
/// watermark with no entry.
#[test]
fn s42d_no_content_type_a_gone_version_and_a_bad_payload_advance_with_no_entry() {
    let (mem, c) = (Mem::default(), ctx());
    version(&mem, &c, b"untyped", 0x31, b"");
    emitted(
        &mem,
        P,
        1,
        EventClass::ObjectCommitted,
        committed(b"untyped", 0x31),
    );
    // no version row: deleted since
    emitted(
        &mem,
        P,
        2,
        EventClass::ObjectCommitted,
        committed(b"gone", 0x32),
    );
    emitted(&mem, P, 3, EventClass::ObjectCommitted, vec![0xFF; 3]);
    let f = IndexFeed::default();
    f.committed(&c, bucket(), P);
    let run = block_on(f.run_once(&mem));
    assert_eq!((run.indexed, run.pages, run.failed), (0, 1, 0));
    assert!(entry_rows(&mem).is_empty());
    assert_eq!(acked(&mem, &c), 3);
    assert_eq!(watermark(&mem, &c, P), Some(3));
}

/// More events than a page: the partition drains page by page in one run, each page its own commit.
#[test]
fn s42d_a_partition_longer_than_a_page_drains_in_one_run() {
    let (mem, c) = (Mem::default(), ctx());
    let n = u64::from(PAGE) + 50;
    for order in 1..=n {
        emitted(
            &mem,
            P,
            order,
            EventClass::ObjectCommitted,
            committed(format!("k{order}").as_bytes(), 0x41),
        );
    }
    version(&mem, &c, b"k7", 0x41, b"text/csv");
    let f = IndexFeed::default();
    f.committed(&c, bucket(), P);
    let _ = mem.counts();
    let run = block_on(f.run_once(&mem));
    assert_eq!((run.indexed, run.pages, run.failed), (1, 2, 0));
    assert_eq!(mem.counts().1, 2, "one commit per page");
    assert_eq!(acked(&mem, &c), n);
    assert_eq!(watermark(&mem, &c, P), Some(n));
}

/// A publication whose answer was lost (it names a reconcile) queues its namespace; a refused one queues nothing.
#[test]
fn s42d_a_publish_that_may_have_committed_queues_its_namespace() {
    let (mem, c) = (Mem::default(), ctx());
    let f = IndexFeed::default();
    f.committed(&c, bucket(), P);
    let _ = block_on(f.run_once(&mem));
    version(&mem, &c, b"lost", 0x51, b"text/plain");
    emitted(
        &mem,
        P,
        1,
        EventClass::ObjectCommitted,
        committed(b"lost", 0x51),
    );
    f.publish_failed(
        &c,
        bucket(),
        &ambiguous_commit(&CommitId::from_bytes([0x52; 16]).unwrap()),
    );
    assert_eq!(block_on(f.run_once(&mem)).indexed, 1);
    let _ = mem.counts();
    f.publish_failed(&c, bucket(), &nv_stx_metadata::authority::conflict());
    assert_eq!(block_on(f.run_once(&mem)), IndexRun::default());
    assert_eq!(mem.counts(), (0, 0, 0));
}

/// SEAM-03 INV-MD-28: a definition the consumer creates is `Building` (objects from before the index have no
/// entries); a stored state, such as the `Ready` a backfill sets, is kept while the watermark advances.
#[test]
fn s42d_first_sight_is_building_and_a_stored_ready_state_is_kept() {
    let (mem, c) = (Mem::default(), ctx());
    let f = IndexFeed::default();
    version(&mem, &c, b"k1", 0x21, b"text/plain");
    emitted(
        &mem,
        P,
        1,
        EventClass::ObjectCommitted,
        committed(b"k1", 0x21),
    );
    f.committed(&c, bucket(), P);
    block_on(f.run_once(&mem));
    assert_eq!(
        definition(&mem, &c).unwrap().index_state().unwrap(),
        IndexState::Building
    );
    // a backfill flips it Ready (simulated: the stored row is rewritten Ready with its watermark)
    let mut d = definition(&mem, &c).unwrap();
    d.state = IndexState::Ready as u32;
    let dk = IndexDefinitionKey {
        bucket: bucket(),
        field_id: FIELD_CONTENT_TYPE,
    };
    let mut body = Vec::new();
    d.encode_body(&mut body).unwrap();
    mem.rows
        .lock()
        .unwrap()
        .insert(dk.encode(&scope(&c)).unwrap(), (1, body));
    // the next page keeps Ready and moves only the watermark
    version(&mem, &c, b"k2", 0x22, b"image/png");
    emitted(
        &mem,
        P,
        2,
        EventClass::ObjectCommitted,
        committed(b"k2", 0x22),
    );
    f.committed(&c, bucket(), P);
    block_on(f.run_once(&mem));
    let d = definition(&mem, &c).unwrap();
    assert_eq!(d.index_state().unwrap(), IndexState::Ready);
    assert_eq!(watermark(&mem, &c, P), Some(2));
}

/// S4.2 (d) backfill (INV-MD-28): objects published before the index was enabled have no event, so the consumer alone
/// leaves the definition `Building`; the backfill indexes each listable head's current version (not an overwritten
/// version, not a delete marker) and then declares the definition `Ready` with its watermark. A second backfill does
/// nothing (the job ended).
#[test]
fn s42d_the_backfill_indexes_objects_without_events_then_marks_the_definition_ready() {
    let (mem, c) = (Mem::default(), ctx());
    // published before the index: heads and versions, no event (old2 was overwritten: its head names 0x33)
    version(&mem, &c, b"old", 0x31, b"image/png");
    head(&mem, &c, b"old", 0x31, EntryKind::Object);
    version(&mem, &c, b"old2", 0x32, b"text/plain");
    version(&mem, &c, b"old2", 0x33, b"text/csv");
    head(&mem, &c, b"old2", 0x33, EntryKind::Object);
    head(&mem, &c, b"gone", 0x34, EntryKind::DeleteMarker);
    // the first PUT after enabling: its version, head and object.committed event
    version(&mem, &c, b"k1", 0x21, b"text/plain");
    head(&mem, &c, b"k1", 0x21, EntryKind::Object);
    emitted(
        &mem,
        P,
        1,
        EventClass::ObjectCommitted,
        committed(b"k1", 0x21),
    );
    let f = IndexFeed::default();
    f.committed(&c, bucket(), P);
    block_on(f.run_once(&mem));
    // the consumer alone: Building, only k1's entry
    let building = definition(&mem, &c).unwrap();
    assert_eq!(building.state, IndexState::Building as u32);
    assert_eq!(entry_rows(&mem).len(), 1);
    let run = block_on(f.backfill_once(&mem));
    assert_eq!((run.backfilled, run.readied, run.failed), (3, 1, 0));
    let ready = definition(&mem, &c).unwrap();
    assert_eq!(ready.state, IndexState::Ready as u32);
    assert_eq!(
        ready.definition_generation,
        building.definition_generation + 1
    );
    assert_eq!(ready.watermark, building.watermark);
    let mut want: Vec<_> = [
        entry_key("text/plain", b"k1", 0x21),
        entry_key("image/png", b"old", 0x31),
        entry_key("text/csv", b"old2", 0x33),
    ]
    .iter()
    .map(|k| k.encode(&scope(&c)).unwrap())
    .collect();
    want.sort();
    assert_eq!(entry_rows(&mem), want);
    // the overwritten version and the delete marker have no entry
    assert!(
        mem.get::<IndexEntry>(&scope(&c), &entry_key("text/plain", b"old2", 0x32))
            .is_none()
    );
    // the job ended: a second backfill reads and writes nothing
    assert_eq!(block_on(f.backfill_once(&mem)), IndexRun::default());
}

/// Stores `d` as the bucket's built-in definition of its field (a state an earlier process committed).
fn store_definition(mem: &Mem, c: &RequestContext, d: &IndexDefinition) {
    let dk = IndexDefinitionKey {
        bucket: bucket(),
        field_id: d.field_id,
    };
    let mut body = Vec::new();
    d.encode_body(&mut body).unwrap();
    mem.rows
        .lock()
        .unwrap()
        .insert(dk.encode(&scope(c)).unwrap(), (1, body));
}

/// A `Building` built-in definition with a watermark (the consumer's), at backfill position `after`.
fn building_at(after: &[u8]) -> IndexDefinition {
    IndexDefinition {
        backfill_after: after.to_vec(),
        ..IndexDefinition::builtin_content_type(
            *bucket().as_bytes(),
            IndexState::Building,
            Some(IndexWatermark {
                snapshot_ts: 3,
                frontier: vec![0; usize::from(PARTITIONS)],
            }),
        )
    }
}

/// `n` objects `o000`.. published before the index (heads and text/plain versions, no events).
fn objects_without_events(mem: &Mem, c: &RequestContext, n: u8) -> Vec<Vec<u8>> {
    (0..n)
        .map(|i| {
            let k = format!("o{i:03}").into_bytes();
            version(mem, c, &k, i + 1, b"text/plain");
            head(mem, c, &k, i + 1, EntryKind::Object);
            k
        })
        .collect()
}

/// (d-3) An interrupted backfill resumes from its stored position: one page commits its entries with its last object
/// key in the definition; the process then dies (its in-memory queue is gone). A fresh IndexFeed, after one PUT into
/// the namespace, picks the `Building` definition up and continues after the stored key: the first page's objects are
/// not read again (their entries, removed here, do not come back), the rest are indexed and the definition goes
/// `Ready` with the position cleared.
#[test]
fn s42d_an_interrupted_backfill_resumes_from_its_stored_position_in_a_fresh_feed() {
    let (mem, c) = (Mem::default(), ctx());
    let objects = objects_without_events(&mem, &c, 150);
    store_definition(&mem, &c, &building_at(b""));
    // the first process: one backfill page, then it dies
    let first = block_on(backfill_page(
        &mem,
        &scope(&c),
        bucket(),
        IndexFields::CONTENT_TYPE,
    ))
    .unwrap();
    assert!(matches!(first, Backfilled::More { indexed: 100 }));
    let d = definition(&mem, &c).unwrap();
    assert_eq!(d.state, IndexState::Building as u32);
    assert_eq!(
        d.backfill_after, objects[99],
        "the page's last key is stored"
    );
    assert_eq!(entry_rows(&mem).len(), 100);
    // drop the first page's entries: a re-read of those objects would put them back
    mem.rows
        .lock()
        .unwrap()
        .retain(|k, _| read_header(k).unwrap().0.record_family != FAMILY_INDEX_ENTRY);
    // a fresh process: one PUT notes the namespace (no event names the bucket)
    let f = IndexFeed::default();
    f.committed(&c, bucket(), P);
    block_on(f.run_once(&mem));
    let run = block_on(f.backfill_once(&mem));
    assert_eq!((run.backfilled, run.readied, run.failed), (50, 1, 0));
    let mut want: Vec<_> = objects[100..]
        .iter()
        .zip(101u8..)
        .map(|(k, g)| entry_key("text/plain", k, g).encode(&scope(&c)).unwrap())
        .collect();
    want.sort();
    assert_eq!(
        entry_rows(&mem),
        want,
        "only the objects after the stored key"
    );
    let ready = definition(&mem, &c).unwrap();
    assert_eq!(ready.state, IndexState::Ready as u32);
    assert!(ready.backfill_after.is_empty(), "Ready clears the position");
}

/// (d-3) A `Building` definition of a bucket no outbox page names (no event at all) is queued by the namespace's first
/// drain in this process and backfilled to `Ready`.
#[test]
fn s42d_a_building_definition_no_page_names_is_backfilled_after_the_first_drain() {
    let (mem, c) = (Mem::default(), ctx());
    let objects = objects_without_events(&mem, &c, 3);
    store_definition(&mem, &c, &building_at(b""));
    let f = IndexFeed::default();
    // nothing queued before a drain of the namespace
    assert_eq!(block_on(f.backfill_once(&mem)), IndexRun::default());
    f.committed(&c, bucket(), P);
    let drained = block_on(f.run_once(&mem));
    assert_eq!(
        (drained.pages, drained.failed),
        (0, 0),
        "no page names the bucket"
    );
    let run = block_on(f.backfill_once(&mem));
    assert_eq!((run.backfilled, run.readied, run.failed), (3, 1, 0));
    assert_eq!(entry_rows(&mem).len(), objects.len());
    assert_eq!(
        definition(&mem, &c).unwrap().index_state().unwrap(),
        IndexState::Ready
    );
}

/// (d-3) Ready clears the stored position: a backfill whose stored key is already the bucket's last finds an empty
/// last page, indexes nothing and flips the definition `Ready` with `backfill_after` empty (a Ready body carrying it
/// would not even encode). A definition no longer `Building` is left as it is.
#[test]
fn s42d_ready_clears_the_stored_backfill_position() {
    let (mem, c) = (Mem::default(), ctx());
    let objects = objects_without_events(&mem, &c, 2);
    store_definition(&mem, &c, &building_at(&objects[1]));
    let done = block_on(backfill_page(
        &mem,
        &scope(&c),
        bucket(),
        IndexFields::CONTENT_TYPE,
    ))
    .unwrap();
    assert!(matches!(
        done,
        Backfilled::Done {
            indexed: 0,
            readied: 1
        }
    ));
    assert!(entry_rows(&mem).is_empty());
    let ready = definition(&mem, &c).unwrap();
    assert_eq!(ready.state, IndexState::Ready as u32);
    assert!(ready.backfill_after.is_empty());
    assert_eq!(ready.definition_generation, 2);
    // the record refuses a resume outside Building
    let mut stale = ready.clone();
    stale.backfill_after = objects[1].clone();
    assert!(stale.encode_body(&mut Vec::new()).is_err());
    // a Ready definition is not backfilled again
    let _ = mem.counts();
    let again = block_on(backfill_page(
        &mem,
        &scope(&c),
        bucket(),
        IndexFields::CONTENT_TYPE,
    ))
    .unwrap();
    assert!(matches!(
        again,
        Backfilled::Done {
            indexed: 0,
            readied: 0
        }
    ));
    assert_eq!(mem.counts().1, 0, "no commit");
}

const BOTH: IndexFields = IndexFields {
    content_type: true,
    size: true,
};
const SIZE_ONLY: IndexFields = IndexFields {
    content_type: false,
    size: true,
};

/// The encoded keys of `entries`, sorted as the store holds them.
fn encoded(c: &RequestContext, entries: &[IndexEntryKey]) -> Vec<Vec<u8>> {
    let mut out: Vec<_> = entries
        .iter()
        .map(|k| k.encode(&scope(c)).unwrap())
        .collect();
    out.sort();
    out
}

/// S4.2 (h): with both built-in indexes on, one `object.committed` event gives the content-type entry and the size
/// entry (the version's logical length) from its one version read, in one commit; each field gets its own `Building`
/// definition with the same watermark. A version with no content type still gets its size entry.
#[test]
fn s42h_one_event_writes_the_content_type_and_size_entries_from_one_version() {
    let (mem, c) = (Mem::default(), ctx());
    version_sized(&mem, &c, b"k1", 0x21, b"text/plain", 1_048_576);
    version_sized(&mem, &c, b"untyped", 0x22, b"", 0);
    emitted(
        &mem,
        P,
        1,
        EventClass::ObjectCommitted,
        committed(b"k1", 0x21),
    );
    emitted(
        &mem,
        P,
        2,
        EventClass::ObjectCommitted,
        committed(b"untyped", 0x22),
    );
    let f = IndexFeed::new(BOTH);
    f.committed(&c, bucket(), P);
    let _ = mem.counts();
    let run = block_on(f.run_once(&mem));
    assert_eq!((run.indexed, run.pages, run.failed), (3, 1, 0));
    assert_eq!(mem.counts().1, 1, "one commit");
    assert_eq!(
        entry_rows(&mem),
        encoded(
            &c,
            &[
                entry_key("text/plain", b"k1", 0x21),
                size_entry(1_048_576, b"k1", 0x21),
                size_entry(0, b"untyped", 0x22),
            ]
        )
    );
    let ct = definition_of(&mem, &c, FIELD_CONTENT_TYPE).unwrap();
    let size = definition_of(&mem, &c, FIELD_SIZE).unwrap();
    assert_eq!(size.index_state().unwrap(), IndexState::Building);
    assert_eq!(ct.index_state().unwrap(), IndexState::Building);
    assert_eq!(
        (size.system_field, size.value_type),
        (SYSTEM_FIELD_SIZE, VALUE_TYPE_U64)
    );
    assert_eq!(size.watermark, ct.watermark);
    assert_eq!(size.watermark.unwrap().frontier[usize::from(P)], 2);
    assert_eq!(acked(&mem, &c), 2);
}

/// S4.2 (h): the size index alone writes size entries and its own definition only (no content-type definition or
/// entry); the content-type index alone writes no size entry (the (d) consumer unchanged).
#[test]
fn s42h_each_switch_writes_only_its_own_field() {
    let (mem, c) = (Mem::default(), ctx());
    version_sized(&mem, &c, b"k1", 0x21, b"text/plain", 7);
    emitted(
        &mem,
        P,
        1,
        EventClass::ObjectCommitted,
        committed(b"k1", 0x21),
    );
    let f = IndexFeed::new(SIZE_ONLY);
    f.committed(&c, bucket(), P);
    assert_eq!(block_on(f.run_once(&mem)).indexed, 1);
    assert_eq!(entry_rows(&mem), encoded(&c, &[size_entry(7, b"k1", 0x21)]));
    assert!(definition_of(&mem, &c, FIELD_CONTENT_TYPE).is_none());
    assert!(definition_of(&mem, &c, FIELD_SIZE).is_some());

    let (mem, c) = (Mem::default(), ctx());
    version_sized(&mem, &c, b"k1", 0x21, b"text/plain", 7);
    emitted(
        &mem,
        P,
        1,
        EventClass::ObjectCommitted,
        committed(b"k1", 0x21),
    );
    let f = IndexFeed::default();
    f.committed(&c, bucket(), P);
    assert_eq!(block_on(f.run_once(&mem)).indexed, 1);
    assert_eq!(
        entry_rows(&mem),
        encoded(&c, &[entry_key("text/plain", b"k1", 0x21)])
    );
    assert!(definition_of(&mem, &c, FIELD_SIZE).is_none());
}

/// S4.2 (h) backfill: with both definitions `Building`, one walk of the heads writes both fields' entries from one
/// version read per head and readies both definitions; a delete marker and an overwritten version get no entry.
#[test]
fn s42h_the_backfill_writes_both_fields_and_readies_both_definitions() {
    let (mem, c) = (Mem::default(), ctx());
    version_sized(&mem, &c, b"a", 0x31, b"image/png", 300);
    head(&mem, &c, b"a", 0x31, EntryKind::Object);
    version_sized(&mem, &c, b"b", 0x32, b"text/plain", 10);
    version_sized(&mem, &c, b"b", 0x33, b"text/csv", 20);
    head(&mem, &c, b"b", 0x33, EntryKind::Object);
    head(&mem, &c, b"gone", 0x34, EntryKind::DeleteMarker);
    let ct = building_at(b"");
    store_definition(&mem, &c, &ct);
    store_definition(
        &mem,
        &c,
        &IndexDefinition::builtin_size(*bucket().as_bytes(), IndexState::Building, ct.watermark),
    );
    let f = IndexFeed::new(BOTH);
    f.committed(&c, bucket(), P);
    block_on(f.run_once(&mem));
    let run = block_on(f.backfill_once(&mem));
    assert_eq!((run.backfilled, run.readied, run.failed), (4, 2, 0));
    assert_eq!(
        entry_rows(&mem),
        encoded(
            &c,
            &[
                entry_key("image/png", b"a", 0x31),
                size_entry(300, b"a", 0x31),
                entry_key("text/csv", b"b", 0x33),
                size_entry(20, b"b", 0x33),
            ]
        )
    );
    for field in [FIELD_CONTENT_TYPE, FIELD_SIZE] {
        let d = definition_of(&mem, &c, field).unwrap();
        assert_eq!(d.index_state().unwrap(), IndexState::Ready, "field {field}");
        assert!(d.backfill_after.is_empty());
    }
    assert_eq!(block_on(f.backfill_once(&mem)), IndexRun::default());
}

/// S4.2 (h) backfill when the size index is enabled after the content-type index went `Ready`: only the size
/// definition is walked (its own position), the `Ready` content-type definition and its entries are left as they are,
/// and a page holds [`PAGE`] heads for the one walked field.
#[test]
fn s42h_a_size_index_enabled_later_is_backfilled_alone() {
    let (mem, c) = (Mem::default(), ctx());
    let objects = objects_without_events(&mem, &c, 120);
    let ready_ct = IndexDefinition::builtin_content_type(
        *bucket().as_bytes(),
        IndexState::Ready,
        building_at(b"").watermark,
    );
    store_definition(&mem, &c, &ready_ct);
    store_definition(
        &mem,
        &c,
        &IndexDefinition::builtin_size(
            *bucket().as_bytes(),
            IndexState::Building,
            ready_ct.watermark.clone(),
        ),
    );
    let first = block_on(backfill_page(&mem, &scope(&c), bucket(), BOTH)).unwrap();
    assert!(matches!(first, Backfilled::More { indexed: 100 }));
    assert_eq!(
        definition_of(&mem, &c, FIELD_SIZE).unwrap().backfill_after,
        objects[99]
    );
    let rest = block_on(backfill_page(&mem, &scope(&c), bucket(), BOTH)).unwrap();
    assert!(matches!(
        rest,
        Backfilled::Done {
            indexed: 20,
            readied: 1
        }
    ));
    let want: Vec<_> = objects
        .iter()
        .zip(1u8..)
        .map(|(k, g)| size_entry(5, k, g))
        .collect();
    assert_eq!(entry_rows(&mem), encoded(&c, &want), "size entries only");
    assert_eq!(
        definition_of(&mem, &c, FIELD_CONTENT_TYPE).unwrap(),
        ready_ct
    );
    assert_eq!(
        definition_of(&mem, &c, FIELD_SIZE)
            .unwrap()
            .index_state()
            .unwrap(),
        IndexState::Ready
    );
}
