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
