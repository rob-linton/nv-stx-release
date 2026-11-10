//! The content-type index consumer's run loop over the audit sealer's in-memory metadata double (test-only, never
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
        bytes_through: None,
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
    let v = ObjectVersion {
        generation: generation(g).as_bytes().to_vec(),
        version_seq: 1,
        public_version: 2,
        kind: EntryKind::Object as i32,
        commit_id: vec![g.wrapping_add(1); 16],
        committed_at_ns: 1,
        logical_length: 5,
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
        upload_id: vec![],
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
            tso_ordered: false,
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

fn definition(mem: &Mem, c: &RequestContext) -> Option<IndexDefinition> {
    mem.get::<IndexDefinition>(
        &scope(c),
        &IndexDefinitionKey {
            bucket: bucket(),
            field_id: FIELD_CONTENT_TYPE,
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
    let f = IndexFeed::new(crate::stamp::tests::ANY);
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
    let f = IndexFeed::new(crate::stamp::tests::ANY);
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
    let f = IndexFeed::new(crate::stamp::tests::ANY);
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
    let f = IndexFeed::new(crate::stamp::tests::ANY);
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
    let f = IndexFeed::new(crate::stamp::tests::ANY);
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
    let f = IndexFeed::new(crate::stamp::tests::ANY);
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

/// Stores `d` as the bucket's built-in definition (a state an earlier process committed).
fn store_definition(mem: &Mem, c: &RequestContext, d: &IndexDefinition) {
    let dk = IndexDefinitionKey {
        bucket: bucket(),
        field_id: FIELD_CONTENT_TYPE,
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
    let first = block_on(backfill_page(&mem, &scope(&c), bucket())).unwrap();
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
    let f = IndexFeed::new(crate::stamp::tests::ANY);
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
    let f = IndexFeed::new(crate::stamp::tests::ANY);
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
    let done = block_on(backfill_page(&mem, &scope(&c), bucket())).unwrap();
    assert!(matches!(
        done,
        Backfilled::Done {
            indexed: 0,
            readied: true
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
    let again = block_on(backfill_page(&mem, &scope(&c), bucket())).unwrap();
    assert!(matches!(
        again,
        Backfilled::Done {
            indexed: 0,
            readied: false
        }
    ));
    assert_eq!(mem.counts().1, 0, "no commit");
}

/// WP-D3-02 task 2: the first page registers the index consumer for `object.committed` only, and that stored
/// registration, not the feed's code, bounds every later read. DENY: with the row's registration replaced by another
/// class set, an `object.committed` event is never served, so nothing is indexed (the cursor still passes it, as a
/// class-filter skip). ALLOW: under its own registration, the event is indexed.
#[test]
fn s42_the_stored_registration_bounds_the_index_consumers_reads() {
    let (mem, c) = (Mem::default(), ctx());
    emitted(
        &mem,
        P,
        1,
        EventClass::ObjectCommitted,
        committed(b"a", 0x41),
    );
    version(&mem, &c, b"a", 0x41, b"text/csv");
    let f = IndexFeed::new(crate::stamp::tests::ANY);
    f.committed(&c, bucket(), P);
    let run = block_on(f.run_once(&mem));
    assert_eq!((run.indexed, run.failed), (1, 0), "ALLOW: indexed");
    let ck = OutboxConsumerKey {
        consumer_id: CONSUMER.into(),
        partition: P,
    };
    let row = mem.get::<OutboxConsumer>(&scope(&c), &ck).unwrap();
    assert_eq!(row.class_filter, vec!["object.committed".to_string()]);
    // the stored registration is replaced by another class set
    block_on(async {
        let s = scope(&c);
        let mut t = mem
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        t.put(
            &ck,
            &OutboxConsumer {
                class_filter: vec!["metering.evidence".into()],
                ..row.clone()
            },
        )
        .unwrap();
        commit_index(t, bucket()).await.unwrap();
    });
    emitted(
        &mem,
        P,
        2,
        EventClass::ObjectCommitted,
        committed(b"b", 0x42),
    );
    version(&mem, &c, b"b", 0x42, b"text/csv");
    f.committed(&c, bucket(), P);
    let run = block_on(f.run_once(&mem));
    assert_eq!((run.indexed, run.failed), (0, 0), "DENY: never served");
    assert_eq!(entry_rows(&mem).len(), 1);
    assert_eq!(
        acked(&mem, &c),
        2,
        "the skipped event is passed, never a gap"
    );
}
