//! S6.20 E3b-3: the T1 audit reserve over the sealer's in-memory metadata double (`audit_sealer::run_tests::Mem`; test
//! only, never integration evidence). The load (one transaction, absent rows, a cursor past its head), the hooks, the
//! sealer's progress, Unknown and its reload, and the tier boundaries through `tier_of` at budget 10.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nv_stx_metadata::authority::{Record, RecordKey, ambiguous_commit, conflict};
use nv_stx_metadata::records::outbox::{OutboxConsumer, OutboxPartitionHead};

use super::*;
use crate::exec::audit_sealer::run_tests::{Mem, block_on, bucket, ctx, scope};

/// A stored row of the double, as a committed transaction would have written it.
fn put_row<R: Record>(mem: &Mem, s: &MetadataScope, k: &R::Key, v: &R) {
    let mut body = Vec::new();
    v.encode_body(&mut body).unwrap();
    mem.rows
        .lock()
        .unwrap()
        .insert(k.encode(s).unwrap(), (1, body));
}

fn head(mem: &Mem, s: &MetadataScope, partition: u16, next_order: u64) {
    put_row(
        mem,
        s,
        &OutboxPartitionHeadKey { partition },
        &OutboxPartitionHead {
            next_order,
            last_event_id: vec![7; 16],
            bytes_emitted: None,
        },
    );
}

fn cursor(mem: &Mem, s: &MetadataScope, partition: u16, acked_order: u64) {
    put_row(
        mem,
        s,
        &OutboxConsumerKey {
            consumer_id: CONSUMER.into(),
            partition,
        },
        &OutboxConsumer {
            consumer_id: CONSUMER.into(),
            mandatory: true,
            class_filter: vec!["audit.required".into()],
            max_evidence_version: 0,
            acked_order,
            consumer_fence: 1,
            updated_ns: 1,
            bytes_acked: None,
        },
    );
}

/// The verdict of a PUT with no pending places of its own.
fn verdict(sealer: &AuditSealer) -> Verdict {
    sealer.reserve().verdict(&ctx(), bucket(), || 0, 0, false)
}

/// ALLOW: the load reads every head and cursor in ONE transaction (one begin, one rollback, no commit), counts
/// `next_order − 1 − acked` per partition, and an absent head or cursor counts 0 events or acked 0.
#[test]
fn e3b3_the_load_reads_every_partition_in_one_transaction() {
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    head(&mem, &s, 0, 6);
    cursor(&mem, &s, 0, 2);
    // partition 7: a head, no cursor (acked 0)
    head(&mem, &s, 7, 3);
    // partition 9: a cursor at its head
    head(&mem, &s, 9, 5);
    cursor(&mem, &s, 9, 4);
    let _ = mem.counts();
    let parts = block_on(read_parts(&mem, &s)).unwrap();
    assert_eq!(mem.counts(), (1, 0, 1), "one transaction, rolled back");
    assert_eq!(parts.len(), usize::from(PARTITIONS));
    assert_eq!(parts[0], Part { next: 6, acked: 2 });
    assert_eq!(parts[7], Part { next: 3, acked: 0 });
    assert_eq!(parts[9], Part { next: 5, acked: 4 });
    // absent rows: no events
    assert_eq!(parts[1], Part { next: 1, acked: 0 });
    let total: u64 = parts.iter().map(|p| p.unsealed()).sum();
    assert_eq!(total, 3 + 2);
}

/// DENY (read failure = Unknown): a cursor past its head is never read as 0; the sealer's load leaves the reading
/// Unknown, so the verdict is Unknown (two-sync). PRESERVE: the consistent rows load and give a known verdict.
#[test]
fn e3b3_a_read_failure_leaves_the_reading_unknown() {
    for broken in [true, false] {
        let (mem, c) = (Mem::default(), ctx());
        let s = scope(&c);
        head(&mem, &s, 3, 2);
        cursor(&mem, &s, 3, if broken { 5 } else { 1 });
        assert!(block_on(read_parts(&mem, &s)).is_err() == broken);
        let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
        sealer.reserve().set_budget(10);
        // first seen: Unknown before any load
        sealer.committed(&c, bucket(), 3);
        assert_eq!(verdict(&sealer), Verdict::Unknown);
        let _ = block_on(sealer.run_once(&mem));
        if broken {
            assert_eq!(verdict(&sealer), Verdict::Unknown);
        } else {
            assert_eq!(verdict(&sealer), Verdict::Below(ReserveTier::Normal));
        }
    }
}

/// Hooks and acks: after a load a `committed` hook adds one event to its partition, and the sealer's committed seal
/// sets the partition's acked to its batch's last position, so the reading drains to the truth.
#[test]
fn e3b3_hooks_add_events_and_the_sealers_progress_acks_them() {
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let ns = ns_key(&c);
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    sealer.committed(&c, bucket(), 4);
    let _ = block_on(sealer.run_once(&mem));
    assert_eq!(sealer.reserve().unsealed(ns), Some(0));
    // three PUTs commit their events in partition 4 (the double's outbox and head), each noted by its hook
    for order in 1..=3 {
        mem.publish(4, order);
        head(&mem, &s, 4, order + 1);
        sealer.committed(&c, bucket(), 4);
    }
    assert_eq!(sealer.reserve().unsealed(ns), Some(3));
    let run = block_on(sealer.run_once(&mem));
    assert_eq!((run.batches, run.events, run.failed), (1, 3, 0));
    assert_eq!(sealer.reserve().unsealed(ns), Some(0));
}

/// Test 7 (ambiguous commit): a publication that failed naming a reconcile marks the namespace Unknown (two-sync),
/// never +1 or 0, until a reload that began after the mark lands; a load that began before it does not make it known.
/// PRESERVE: a publication refused outright (no reconcile) changes nothing.
#[test]
fn e3b3_an_ambiguous_commit_is_unknown_until_its_reload_lands() {
    let (mem, c) = (Mem::default(), ctx());
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    sealer.reserve().set_budget(10);
    sealer.committed(&c, bucket(), 0);
    let _ = block_on(sealer.run_once(&mem));
    assert_eq!(verdict(&sealer), Verdict::Below(ReserveTier::Normal));
    // PRESERVE: a refused publication committed nothing
    sealer.publish_failed(&c, bucket(), &conflict());
    assert_eq!(verdict(&sealer), Verdict::Below(ReserveTier::Normal));
    // DENY: the commit may have landed
    let commit = nv_stx_types::id::CommitId::from_bytes([9; 16]).unwrap();
    sealer.publish_failed(&c, bucket(), &ambiguous_commit(&commit));
    assert_eq!(verdict(&sealer), Verdict::Unknown);
    // a load that began before a second mark does not land
    let ns = ns_key(&c);
    let epoch = sealer.reserve().begin_load(ns).unwrap();
    sealer.committed_somewhere(&c, bucket());
    sealer.reserve().end_load(
        ns,
        epoch,
        block_on(read_parts(&mem, &scope(&c))),
        Instant::now(),
    );
    assert_eq!(verdict(&sealer), Verdict::Unknown);
    // the sealer's next pass reloads it
    let _ = block_on(sealer.run_once(&mem));
    assert_eq!(verdict(&sealer), Verdict::Below(ReserveTier::Normal));
}

/// The tier is `tier_of`'s, at its boundaries (budget 10): 7 normal, 8 warn, 9 mutation-floor, 10 recovery-floor. A
/// pending place counts one event; the asking PUT's own place does not count against itself. The S6.19 two-sync
/// fallback (more than one storage node) is Unknown.
#[test]
fn e3b3_the_tier_comes_from_tier_of_at_its_boundaries() {
    let c = ctx();
    for (used, want) in [
        (7, Verdict::Below(ReserveTier::Normal)),
        (8, Verdict::Below(ReserveTier::Warn)),
        (9, Verdict::Floor(ReserveTier::MutationFloor)),
        (10, Verdict::Floor(ReserveTier::RecoveryFloor)),
    ] {
        let r = AuditReserve::new(10);
        r.preload(used);
        assert_eq!(r.verdict(&c, bucket(), || 0, 0, false), want, "{used}");
        assert_eq!(
            tier_of(used, 10),
            match want {
                Verdict::Below(t) | Verdict::Floor(t) => t,
                Verdict::Unknown => panic!("a known reading"),
            }
        );
    }
    let r = AuditReserve::new(10);
    r.preload(8);
    // one pending place: 9, the floor
    assert_eq!(
        r.verdict(&c, bucket(), || 1, 0, false),
        Verdict::Floor(ReserveTier::MutationFloor)
    );
    // ...unless it is the asking PUT's own
    assert_eq!(
        r.verdict(&c, bucket(), || 1, 1, false),
        Verdict::Below(ReserveTier::Warn)
    );
    assert_eq!(r.verdict(&c, bucket(), || 0, 0, true), Verdict::Unknown);
}

/// nv-stx5 (exact pending): a one-sync place taken for a bucket the namespace's reading has never seen counts in the
/// verdict at once (`BenchAck::pending_all`), and stops counting when it finishes. Budget 10, 8 unsealed: Warn; the
/// unseen bucket's place makes 9, the floor.
#[cfg(feature = "bed-config-source")]
#[test]
fn e3b3_a_place_of_a_bucket_the_reserve_never_saw_counts_at_once() {
    let sealer = std::sync::Arc::new(AuditSealer::new(
        [1; 16],
        None,
        None,
        crate::stamp::tests::ANY,
    ));
    sealer.reserve().set_budget(10);
    sealer.reserve().preload(8);
    let ack = std::sync::Arc::new(crate::exec::bench_ack::BenchAck::default());
    ack.set_sealer(std::sync::Arc::clone(&sealer));
    let check = ReserveCheck::of(&ack).expect("harness: a sealer is set");
    assert_eq!(
        check.verdict(&ctx(), bucket(), 0),
        Verdict::Below(ReserveTier::Warn)
    );
    let unseen = nv_stx_types::id::BucketId::from_bytes([0x77; 16]).unwrap();
    assert_ne!(unseen, bucket(), "harness: another bucket");
    let place = ack.admit(unseen, b"k").expect("harness: a place");
    assert_eq!(
        check.verdict(&ctx(), bucket(), 0),
        Verdict::Floor(ReserveTier::MutationFloor),
        "a place of a bucket the reserve never saw did not count"
    );
    ack.finish(&place);
    assert_eq!(
        check.verdict(&ctx(), bucket(), 0),
        Verdict::Below(ReserveTier::Warn)
    );
}

/// S6.20 E3b-3 (SEAM-03 co-owner): the exec Complete arm's reserve step after its commit (`serve::complete_committed`)
/// moves the namespace's reading by the Complete's upper bound at once, with no sealer pass: 1 (its gc.handoff) when no
/// `object.committed` ID was minted, 2 when one was. Limit: the Complete's commit itself (`complete_upload`, concrete
/// over TiKV in the arm) is not driven here; no in-memory Complete harness exists.
#[test]
fn e3b3_a_complete_counts_its_upper_bound_before_any_seal() {
    let key = nv_stx_types::name::ObjectKey::from_wire_bytes(b"k").unwrap();
    for (minted, expected) in [(false, 1u64), (true, 2)] {
        let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
        sealer.reserve().preload(0);
        sealer.reserve().note(&ctx(), bucket());
        let ns = ns_key(&ctx());
        let before = sealer.reserve().unsealed(ns).expect("harness: known");
        crate::exec::serve::complete_committed(&sealer, &ctx(), bucket(), &key, minted);
        assert_eq!(
            sealer.reserve().unsealed(ns),
            Some(before + expected),
            "a Complete (object.committed minted: {minted}) did not count its events at once"
        );
    }
}

/// B8 for Complete (nv-stx6's finding of 11 November 2026): the bench start a one-sync Complete runs under, its host's
/// sealer at T1 budget 10 and, when `preload` is set, every namespace known at once with that many unsealed events (the
/// sealer paused: nothing drains it); `None` leaves every namespace without a reading.
fn complete_start(
    preload: Option<u64>,
) -> (
    std::sync::Arc<crate::exec::bench_ack::BenchAck>,
    std::sync::Arc<AuditSealer>,
) {
    let sealer = std::sync::Arc::new(AuditSealer::new(
        [1; 16],
        None,
        None,
        crate::stamp::tests::ANY,
    ));
    sealer.reserve().set_budget(10);
    if let Some(n) = preload {
        sealer.reserve().preload(n);
    }
    let ack = std::sync::Arc::new(crate::exec::bench_ack::BenchAck::default());
    ack.set_sealer(std::sync::Arc::clone(&sealer));
    (ack, sealer)
}

/// B8 for Complete, the fail-closed pair (SEAM-18 INV-TEL-02; budget 10, sealer paused), through `complete_gate`, the
/// step `SessionExec::complete_one_sync` runs before the key's place. DENY: at the floor (9 unsealed: mutation-floor) the
/// one-sync Complete is refused with `TEL_AUDIT_RESERVE_FULL`, `Effect::None`, no place taken, and the fallback count
/// rises. ALLOW: one event below the floor (8: warn) it goes on one-sync, with no fallback counted. Neither moves the
/// reading.
#[test]
fn b8_a_one_sync_complete_at_the_floor_is_refused_and_one_below_goes_on() {
    for (unsealed, refused) in [(9u64, true), (8, false)] {
        let (ack, sealer) = complete_start(Some(unsealed));
        let before = ack.fallbacks();
        let gate = complete_gate(&ack, &ctx(), bucket());
        if refused {
            let CompleteGate::Refused(e) = &gate else {
                panic!("a Complete at the floor was not refused: {gate:?}");
            };
            assert_eq!(e.code(), nv_stx_errors::tel::TEL_AUDIT_RESERVE_FULL);
            assert_eq!(e.effect(), nv_stx_errors::Effect::None);
            assert_eq!(ack.fallbacks(), before + 1, "fell_back counts it");
        } else {
            assert!(
                matches!(gate, CompleteGate::OneSync),
                "a Complete below the floor did not go on one-sync: {gate:?}"
            );
            assert_eq!(ack.fallbacks(), before, "no fallback below the floor");
        }
        assert_eq!(ack.pending(bucket()), 0, "the gate takes no place");
        assert_eq!(sealer.reserve().unsealed(ns_key(&ctx())), Some(unsealed));
    }
}

/// B8 for Complete: a namespace with no reading (never loaded, or Unknown after an ambiguous commit) sends the Complete
/// to two-sync, never refused and never answered one-sync, and counts a fallback, as a one-sync PUT's Unknown does.
#[test]
fn b8_a_one_sync_complete_with_no_reading_goes_two_sync() {
    let (ack, _sealer) = complete_start(None);
    let before = ack.fallbacks();
    let gate = complete_gate(&ack, &ctx(), bucket());
    assert!(
        matches!(gate, CompleteGate::TwoSync),
        "Unknown did not go two-sync: {gate:?}"
    );
    assert_eq!(ack.fallbacks(), before + 1);
    // PRESERVE: a start with no sealer reads no reserve (the bench path alone)
    let bare = std::sync::Arc::new(crate::exec::bench_ack::BenchAck::default());
    assert!(matches!(
        complete_gate(&bare, &ctx(), bucket()),
        CompleteGate::OneSync
    ));
}

/// The ordered publication of a one-sync Complete of `key` (its pinned root and lengths are never read here).
fn ordered<'a>(
    ctx: &'a nv_stx_types::context::RequestContext,
    key: &'a nv_stx_types::name::ObjectKey,
    committed_event: bool,
) -> nv_stx_object_io::pipeline::multipart::OrderedComplete<'a> {
    use nv_stx_types::id::{CommitId, InternalGenerationId, ManifestId, OutboxEventId, UploadId};
    nv_stx_object_io::pipeline::multipart::OrderedComplete {
        ctx,
        bucket: bucket(),
        key,
        upload_id: UploadId::from_bytes([0x31; 16]).unwrap(),
        generation: InternalGenerationId::from_bytes([0x32; 16]).unwrap(),
        commit_id: CommitId::from_bytes([0x33; 16]).unwrap(),
        manifest_id: ManifestId::from_bytes([0x34; 16]).unwrap(),
        order_ns: 1,
        placement_generation: 1,
        root_page: &[],
        logical_length: 0,
        etag: &[],
        handoff_event_id: OutboxEventId::from_bytes([0x35; 16]).unwrap(),
        committed_event_id: committed_event.then(|| OutboxEventId::from_bytes([0x36; 16]).unwrap()),
    }
}

/// An outbox event of `class` at `(partition, order)`, as the Complete's publication committed it.
fn complete_event(
    mem: &Mem,
    partition: u16,
    order: u64,
    class: nv_stx_metadata::outbox::EventClass,
) {
    use nv_stx_metadata::authority::OutboxEventKey;
    use nv_stx_metadata::records::outbox::{OutboxEvent, event_type};
    let id = nv_stx_types::id::OutboxEventId::from_bytes([u8::try_from(order).unwrap() + 0x40; 16])
        .unwrap();
    let k = OutboxEventKey {
        partition,
        commit_order: order,
        event: id,
    };
    let e = OutboxEvent {
        bytes_through: None,
        id: id.as_bytes().to_vec(),
        r#type: event_type(class),
        time_ns: 1,
        partition: u32::from(partition),
        commit_order: order,
        commit_id: Vec::new(),
        policy_generation: 1,
        trace_id: Vec::new(),
        data: vec![7; 40],
    };
    mem.outbox
        .lock()
        .unwrap()
        .insert((partition, order), (k, e));
}

/// B8 for Complete, ALLOW (nv-stx6's finding: #1804's background publication never fed the sealer): the one-sync
/// Complete's publication reports to the sealer through `route_put::complete_ordered_to_sealer`, the step
/// `MdPublisher::complete_upload_ordered` runs after its commit. Committed, its events count in the namespace's
/// reserve at once (1: its gc.handoff; 2 with a minted object.committed), and its partition is queued. The reserve's
/// acks are the sealer's committed cursor alone (INV-TEL-02), which moves only with a sealed batch ending at an
/// `audit.required` event; a Complete writes none, so its events are acked by the seal of the next audit event in its
/// partition (here a later PUT's, which lands in the same object partition): after that pass the reading is 0.
/// Limit (reported, not encoded here): with no later audit event in that partition the Complete's events stay counted.
#[test]
fn b8_a_one_sync_completes_publication_counts_in_the_reserve_and_is_sealed() {
    use nv_stx_metadata::outbox::EventClass;
    use nv_stx_object_io::pipeline::multipart::CompleteFate;
    let key = nv_stx_types::name::ObjectKey::from_wire_bytes(b"k").unwrap();
    for minted in [false, true] {
        let (mem, c) = (Mem::default(), ctx());
        let s = scope(&c);
        let ns = ns_key(&c);
        let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
        sealer.reserve().set_budget(10);
        sealer.reserve().preload(0);
        sealer.reserve().note(&c, bucket());
        let p = nv_stx_object_io::pipeline::committed_event::partition_of(bucket(), &key);
        let req = ordered(&c, &key, minted);
        crate::exec::route_put::complete_ordered_to_sealer(
            &sealer,
            &req,
            &Ok((CompleteFate::Published, false)),
        );
        let n = 1 + u64::from(minted);
        assert_eq!(
            sealer.reserve().unsealed(ns),
            Some(n),
            "the Complete's publication (object.committed minted: {minted}) did not count in the reserve"
        );
        complete_event(&mem, p, 1, EventClass::GcHandoff);
        if minted {
            complete_event(&mem, p, 2, EventClass::ObjectCommitted);
        }
        // a later PUT's audit event in the same partition, noted by its own hook
        mem.publish(p, n + 1);
        sealer.committed(&c, bucket(), p);
        assert_eq!(sealer.reserve().unsealed(ns), Some(n + 1));
        head(&mem, &s, p, n + 2);
        let run = block_on(sealer.run_once(&mem));
        assert_eq!((run.batches, run.events, run.failed), (1, 1, 0));
        assert_eq!(
            sealer.reserve().unsealed(ns),
            Some(0),
            "the sealer's pass did not ack the Complete's events (minted: {minted})"
        );
    }
}

/// B8 for Complete, DENY: a one-sync Complete's publication that failed naming a reconcile (it may have committed) turns
/// the namespace Unknown, so the next one-sync Complete or PUT goes two-sync until its reload lands. PRESERVE: one refused
/// outright (no reconcile) committed nothing and changes nothing.
#[test]
fn b8_a_one_sync_completes_ambiguous_publication_turns_the_reserve_unknown() {
    let key = nv_stx_types::name::ObjectKey::from_wire_bytes(b"k").unwrap();
    let c = ctx();
    let sealer = AuditSealer::new([1; 16], None, None, crate::stamp::tests::ANY);
    sealer.reserve().set_budget(10);
    sealer.reserve().preload(0);
    sealer.reserve().note(&c, bucket());
    let req = ordered(&c, &key, true);
    crate::exec::route_put::complete_ordered_to_sealer(&sealer, &req, &Err(conflict()));
    assert_eq!(verdict(&sealer), Verdict::Below(ReserveTier::Normal));
    let commit = nv_stx_types::id::CommitId::from_bytes([0x33; 16]).unwrap();
    crate::exec::route_put::complete_ordered_to_sealer(
        &sealer,
        &req,
        &Err(ambiguous_commit(&commit)),
    );
    assert_eq!(verdict(&sealer), Verdict::Unknown);
}
