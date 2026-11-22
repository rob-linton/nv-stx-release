//! SEAM-03 §3.12 outbox retention over the audit sealer's in-memory metadata double (test-only, never integration
//! evidence): the reclaimer's trim pass (object-io `trim_outbox`) and an optional consumer's reset past a trimmed
//! prefix. The XO's four cases first (9 November 2026), then an absent mandatory row, a clock that has issued nothing,
//! and the reset.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_metadata::authority::{OutboxConsumerKey, Record, RecordKey, TxnOptions};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::outbox::OutboxConsumer;
use nv_stx_metadata::records::outbox::event_type;
use nv_stx_types::id::OutboxEventId;

use super::*;
use crate::exec::audit_sealer::CONSUMER as SEALER;
use crate::exec::audit_sealer::run_tests::{Mem, block_on, ctx, scope};
use crate::exec::metering_consumer::{CONSUMER as METERING, HELD};

const P: u16 = 9;
const HOUR: i64 = 3_600 * 1_000_000_000;
const NOW: i64 = 1_000 * HOUR;
/// Past the 24 h window.
const OLD: i64 = NOW - 25 * HOUR;
/// Inside it.
const FRESH: i64 = NOW - HOUR;

fn event(mem: &Mem, order: u64, time_ns: i64) {
    event_of(mem, order, time_ns, EventClass::AuditRequired);
}

fn event_of(mem: &Mem, order: u64, time_ns: i64, class: EventClass) {
    let mut id = [0x50; 16];
    id[8..].copy_from_slice(&order.to_be_bytes());
    let id = OutboxEventId::from_bytes(id).unwrap();
    let k = OutboxEventKey {
        partition: P,
        commit_order: order,
        event: id,
    };
    let e = OutboxEvent {
        bytes_through: None,
        id: id.as_bytes().to_vec(),
        r#type: event_type(class),
        time_ns,
        partition: u32::from(P),
        commit_order: order,
        commit_id: Vec::new(),
        policy_generation: 1,
        trace_id: Vec::new(),
        data: vec![1; 8],
    };
    mem.outbox.lock().unwrap().insert((P, order), (k, e));
}

fn cursor(mem: &Mem, consumer: &str, acked: u64) {
    let c = ctx();
    let key = OutboxConsumerKey {
        consumer_id: consumer.into(),
        partition: P,
    }
    .encode(&scope(&c))
    .unwrap();
    let mut body = Vec::new();
    OutboxConsumer {
        bytes_acked: None,
        consumer_id: consumer.into(),
        mandatory: true,
        class_filter: Vec::new(),
        max_evidence_version: 0,
        acked_order: acked,
        consumer_fence: 1,
        updated_ns: 1,
    }
    .encode_body(&mut body)
    .unwrap();
    mem.rows.lock().unwrap().insert(key, (1, body));
}

fn retained(mem: &Mem) -> Vec<u64> {
    mem.outbox
        .lock()
        .unwrap()
        .keys()
        .filter(|(p, _)| *p == P)
        .map(|(_, o)| *o)
        .collect()
}

fn trim(mem: &Mem, r: &Reclaimer, now_ns: i64) -> usize {
    block_on(r.trim(mem, &ctx(), now_ns))
}

#[test]
fn an_event_acked_by_every_mandatory_consumer_and_older_than_24_h_is_trimmed() {
    let (mem, r) = (
        Mem::default(),
        Reclaimer::new(Duration::from_secs(1), crate::stamp::tests::ANY),
    );
    for o in 1..=3 {
        event(&mem, o, OLD);
    }
    cursor(&mem, SEALER, 3);
    cursor(&mem, RECLAIM_CONSUMER, 3);
    assert_eq!(trim(&mem, &r, NOW), 3);
    assert!(retained(&mem).is_empty());
    assert_eq!((r.trimmed(), r.trim_held()), (3, 0));
    // one commit, under its own marker
    assert_eq!(mem.markers.lock().unwrap().len(), 1);
    // a second pass has nothing to do and commits nothing
    let _ = mem.counts();
    assert_eq!(trim(&mem, &r, NOW), 0);
    assert_eq!(mem.counts().1, 0);
}

#[test]
fn an_event_unacked_by_any_mandatory_consumer_is_kept() {
    let (mem, r) = (
        Mem::default(),
        Reclaimer::new(Duration::from_secs(1), crate::stamp::tests::ANY),
    );
    for o in 1..=3 {
        event(&mem, o, OLD);
    }
    // reclaim passed all three, the sealer only the first
    cursor(&mem, SEALER, 1);
    cursor(&mem, RECLAIM_CONSUMER, 3);
    assert_eq!(trim(&mem, &r, NOW), 1);
    assert_eq!(retained(&mem), vec![2, 3]);
}

#[test]
fn an_event_inside_24_h_is_kept() {
    let (mem, r) = (
        Mem::default(),
        Reclaimer::new(Duration::from_secs(1), crate::stamp::tests::ANY),
    );
    event(&mem, 1, OLD);
    event(&mem, 2, OLD);
    event(&mem, 3, FRESH);
    cursor(&mem, SEALER, 3);
    cursor(&mem, RECLAIM_CONSUMER, 3);
    assert_eq!(trim(&mem, &r, NOW), 2);
    assert_eq!(retained(&mem), vec![3]);
    assert_eq!(r.trim_held(), 0, "a fresh event is not held by anyone");
}

#[test]
fn a_mandatory_consumer_that_lags_holds_the_trim_and_is_counted() {
    let (mem, r) = (
        Mem::default(),
        Reclaimer::new(Duration::from_secs(1), crate::stamp::tests::ANY),
    );
    for o in 1..=4 {
        event(&mem, o, OLD);
    }
    cursor(&mem, SEALER, 4);
    cursor(&mem, RECLAIM_CONSUMER, 1);
    assert_eq!(trim(&mem, &r, NOW), 1);
    assert_eq!(retained(&mem), vec![2, 3, 4]);
    assert_eq!(r.trim_held(), 1);
    // object-io names the consumer that held it
    let c = ctx();
    let t = block_on(trim_outbox(
        &mem,
        &scope(&c),
        P,
        &MANDATORY_CONSUMERS,
        &HELD,
        crate::exec::audit_sealer::run_tests::bucket(),
        NOW,
        mint,
    ))
    .unwrap();
    assert_eq!(t.trimmed, 0);
    assert_eq!(t.held_by.as_deref(), Some(RECLAIM_CONSUMER));
    // once it catches up, the rest goes
    cursor(&mem, RECLAIM_CONSUMER, 4);
    assert_eq!(trim(&mem, &r, NOW), 3);
    assert!(retained(&mem).is_empty());
}

#[test]
fn a_mandatory_consumer_with_no_cursor_row_holds_the_trim() {
    let (mem, r) = (
        Mem::default(),
        Reclaimer::new(Duration::from_secs(1), crate::stamp::tests::ANY),
    );
    event(&mem, 1, OLD);
    cursor(&mem, SEALER, 1);
    assert_eq!(trim(&mem, &r, NOW), 0);
    assert_eq!(retained(&mem), vec![1]);
    assert_eq!(r.trim_held(), 1);
}

#[test]
fn nothing_is_trimmed_before_the_commit_clock_has_issued_a_time() {
    let (mem, r) = (
        Mem::default(),
        Reclaimer::new(Duration::from_secs(1), crate::stamp::tests::ANY),
    );
    event(&mem, 1, OLD);
    cursor(&mem, SEALER, 1);
    cursor(&mem, RECLAIM_CONSUMER, 1);
    assert_eq!(trim(&mem, &r, i64::MIN), 0);
    assert_eq!(retained(&mem), vec![1]);
}

#[test]
fn an_optional_consumer_behind_a_trim_resets_to_the_first_retained_event() {
    let (mem, r) = (
        Mem::default(),
        Reclaimer::new(Duration::from_secs(1), crate::stamp::tests::ANY),
    );
    for o in 1..=3 {
        event(&mem, o, OLD);
    }
    event(&mem, 4, FRESH);
    cursor(&mem, SEALER, 2);
    cursor(&mem, RECLAIM_CONSUMER, 2);
    assert_eq!(trim(&mem, &r, NOW), 2);
    let c = ctx();
    let s = scope(&c);
    let mut t = block_on(mem.begin(&s, TxnOptions::publication(s.deadline()))).unwrap();
    // a consumer at 1 is behind the trimmed prefix (1..=2): MD_FEED_GAP, and the reset reads from order 3
    let e = block_on(t.outbox_after(P, 1, MAX_OUTBOX_READ)).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::md::MD_FEED_GAP);
    let before = feed_gap_resets();
    let rows = block_on(outbox_after_or_reset(
        &mut t,
        "test.optional",
        P,
        1,
        MAX_OUTBOX_READ,
    ))
    .unwrap();
    assert_eq!(
        rows.iter().map(|(k, _)| k.commit_order).collect::<Vec<_>>(),
        vec![3, 4]
    );
    assert!(feed_gap_resets() > before);
    // a consumer at the trim point reads on as before
    let rows = block_on(t.outbox_after(P, 2, MAX_OUTBOX_READ)).unwrap();
    assert_eq!(rows.len(), 2);
    let _ = block_on(t.rollback());
}

/// Review HIGH-1: one trim transaction deletes at most `TRIM_BATCH` (255) events, so its write set with the marker
/// stays within CP-019's `MAX_MUTATIONS` (256); the reclaimer's pass takes the rest in further transactions.
#[test]
fn one_trim_transaction_stays_within_the_mutation_bound_and_the_pass_takes_the_rest() {
    let (mem, r) = (
        Mem::default(),
        Reclaimer::new(Duration::from_secs(1), crate::stamp::tests::ANY),
    );
    for o in 1..=600 {
        event(&mem, o, OLD);
    }
    cursor(&mem, SEALER, 600);
    cursor(&mem, RECLAIM_CONSUMER, 600);
    let c = ctx();
    let t = block_on(trim_outbox(
        &mem,
        &scope(&c),
        P,
        &MANDATORY_CONSUMERS,
        &HELD,
        crate::exec::audit_sealer::run_tests::bucket(),
        NOW,
        mint,
    ))
    .unwrap();
    assert_eq!(t.trimmed, TRIM_BATCH as usize);
    assert!(TRIM_BATCH < u32::from(nv_stx_metadata::authority::MAX_MUTATIONS));
    let _ = mem.counts();
    assert_eq!(trim(&mem, &r, NOW), 600 - TRIM_BATCH as usize);
    assert!(retained(&mem).is_empty());
    assert_eq!(mem.counts().1, 2, "two more transactions (255 + 90)");
}

/// (S3.9 slice 5a, SEAM-03 owner ruling (ii) point 3) An `Unknown` row (a later release's class this binary does not
/// register) is trimmed by the very floor every row is, never earlier: it survives while a mandatory consumer's cursor
/// is below it, and while it is inside the retention window even once every cursor passed it; only then is it trimmed.
#[test]
fn an_unknown_row_is_trimmed_only_at_the_floor_every_row_is() {
    let (mem, r) = (
        Mem::default(),
        Reclaimer::new(Duration::from_secs(1), crate::stamp::tests::ANY),
    );
    for o in 1..=3 {
        event(&mem, o, OLD);
    }
    event(&mem, 4, FRESH);
    for o in [2, 4] {
        mem.outbox
            .lock()
            .unwrap()
            .get_mut(&(P, o))
            .unwrap()
            .1
            .r#type = "nvstx.some-later-class.v1".into();
    }
    // the sealer acked only order 1: the unknown row 2 is kept, with everything after it
    cursor(&mem, SEALER, 1);
    cursor(&mem, RECLAIM_CONSUMER, 4);
    assert_eq!(trim(&mem, &r, NOW), 1);
    assert_eq!(retained(&mem), vec![2, 3, 4]);
    // every cursor past all four: 2 and 3 are trimmed; the unknown row 4 is inside the window and stays
    cursor(&mem, SEALER, 4);
    assert_eq!(trim(&mem, &r, NOW), 2);
    assert_eq!(retained(&mem), vec![4]);
    // once it is past the window too, it goes like any other row
    assert_eq!(trim(&mem, &r, NOW + 24 * HOUR), 1);
    assert!(retained(&mem).is_empty());
}

/// WP-D3-02 task 2, SEAM-25 INV-BIL-03: `cp023.metering` holds the trim at the first `metering.evidence` event it
/// has not acknowledged, with no row (cursor 0) and with a row behind it, and is named as the holder (DENY: no evidence
/// is trimmed before CP-023 reads it). The events of other classes before it go as before.
#[test]
fn the_metering_consumer_holds_the_trim_at_its_first_unread_evidence() {
    let (mem, r) = (
        Mem::default(),
        Reclaimer::new(Duration::from_secs(1), crate::stamp::tests::ANY),
    );
    event(&mem, 1, OLD);
    event_of(&mem, 2, OLD, EventClass::MeteringEvidence);
    event(&mem, 3, OLD);
    event_of(&mem, 4, OLD, EventClass::MeteringEvidence);
    cursor(&mem, SEALER, 4);
    cursor(&mem, RECLAIM_CONSUMER, 4);
    // no cp023.metering row: held at order 2
    assert_eq!(trim(&mem, &r, NOW), 1);
    assert_eq!(retained(&mem), vec![2, 3, 4]);
    assert_eq!(r.trim_held(), 1);
    let c = ctx();
    let held = || {
        block_on(trim_outbox(
            &mem,
            &scope(&c),
            P,
            &MANDATORY_CONSUMERS,
            &HELD,
            crate::exec::audit_sealer::run_tests::bucket(),
            NOW,
            mint,
        ))
        .unwrap()
    };
    let t = held();
    assert_eq!((t.trimmed, t.held_by.as_deref()), (0, Some(METERING)));
    // a row that read through order 2 passes it and holds at the next evidence, order 4
    cursor(&mem, METERING, 2);
    assert_eq!(trim(&mem, &r, NOW), 2);
    assert_eq!(retained(&mem), vec![4]);
    let t = held();
    assert_eq!((t.trimmed, t.held_by.as_deref()), (0, Some(METERING)));
    // once it has read all of them, the rest goes
    cursor(&mem, METERING, 4);
    assert_eq!(trim(&mem, &r, NOW), 1);
    assert!(retained(&mem).is_empty());
}

/// S4.20 P1b-3c2 (XO, 19 November 2026; SEAM-25 INV-BIL-03, SEAM-03 §3.12): the trim holds `metering.evidence` until
/// CP-023 acks it and trims it after. The consumer is registered by the product start's path (purpose 49, cursor 0 in
/// every partition); five evidence events past the window are written; the trim takes none of them (DENY: held by
/// `cp023.metering` at cursor 0). CP-023 then acks order 3 through the provider operation `outbox.consumer_ack`
/// (purpose 47, the kernel's mint); the next trim takes orders 1..=3 and keeps 4 and 5, still held by the consumer
/// (ALLOW, and PRESERVE past the ack).
#[cfg(all(feature = "provider-cp-019", feature = "data-path"))]
#[test]
fn s420_the_trim_holds_metering_evidence_until_cp023_acks_and_trims_it_after() {
    use crate::scc_metadata::provider_records::mem_ops::{MemOps, OneNamespace, tick_request};
    let (mem, r) = (
        Mem::default(),
        Reclaimer::new(Duration::from_secs(1), crate::stamp::tests::ANY),
    );
    let c = ctx();
    let mut ops = MemOps::new(&mem, OneNamespace::active(*c.scope()));
    ops.register();
    for o in 1..=5 {
        event_of(&mem, o, OLD, EventClass::MeteringEvidence);
    }
    ops.set_head(P, 6);
    // the other mandatory consumers are through all five, so only cp023.metering can hold them
    cursor(&mem, SEALER, 5);
    cursor(&mem, RECLAIM_CONSUMER, 5);
    let held = || {
        block_on(trim_outbox(
            &mem,
            &scope(&c),
            P,
            &MANDATORY_CONSUMERS,
            &HELD,
            crate::exec::audit_sealer::run_tests::bucket(),
            NOW,
            mint,
        ))
        .unwrap()
    };
    // DENY: nothing is trimmed past the registered cursor 0
    assert_eq!(trim(&mem, &r, NOW), 0);
    assert_eq!(retained(&mem), vec![1, 2, 3, 4, 5]);
    let t = held();
    assert_eq!((t.trimmed, t.held_by.as_deref()), (0, Some(METERING)));
    // CP-023 acks order 3 through the provider operation
    let a = ops.dispatch(&tick_request(
        crate::scc_metadata::provider_records::OP_CONSUMER_ACK,
        *c.scope(),
        &serde_json::json!({"consumer": METERING, "partition": P, "order": 3}),
    ));
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    // ALLOW: the acked events go, the rest stay held by the consumer
    assert_eq!(trim(&mem, &r, NOW), 3);
    assert_eq!(retained(&mem), vec![4, 5]);
    let t = held();
    assert_eq!((t.trimmed, t.held_by.as_deref()), (0, Some(METERING)));
}

/// WP-D3-02 task 2 PRESERVE: a partition with no metering evidence trims as before, though `cp023.metering` has no
/// row (it never holds another class), and the other consumers still hold their events.
#[test]
fn the_metering_consumer_never_holds_another_class() {
    let (mem, r) = (
        Mem::default(),
        Reclaimer::new(Duration::from_secs(1), crate::stamp::tests::ANY),
    );
    for o in 1..=3 {
        event_of(&mem, o, OLD, EventClass::ObjectCommitted);
    }
    cursor(&mem, SEALER, 3);
    cursor(&mem, RECLAIM_CONSUMER, 2);
    assert_eq!(trim(&mem, &r, NOW), 2);
    assert_eq!(retained(&mem), vec![3]);
    cursor(&mem, RECLAIM_CONSUMER, 3);
    assert_eq!(trim(&mem, &r, NOW), 1);
    assert!(retained(&mem).is_empty());
}

/// S4.20 review H1 ALLOW: `cp023.metering` registered at 0 by the product start, other-class events 1..=3 trimmed
/// ahead of its evidence at 4 and 5. Its read resumes at the first retained event with no `feed_gap` and one WARN
/// naming the skipped orders, loses no evidence, and its ack at 5 releases the trim, which then removes 4 and 5.
#[test]
fn s420_h1_the_metering_consumer_resumes_past_a_trimmed_prefix_of_other_classes_and_loses_no_evidence()
 {
    use crate::scc_metadata::provider_records::mem_ops::{MemOps, OneNamespace, tick_request};
    use crate::scc_metadata::provider_records::{OP_CONSUMER_ACK, OP_CONSUMER_READ};
    let (mem, r) = (
        Mem::default(),
        Reclaimer::new(Duration::from_secs(1), crate::stamp::tests::ANY),
    );
    let c = ctx();
    let mut ops = MemOps::new(&mem, OneNamespace::active(*c.scope()));
    ops.register();
    for o in 1..=3 {
        event_of(&mem, o, OLD, EventClass::ObjectCommitted);
    }
    for o in 4..=5 {
        event_of(&mem, o, OLD, EventClass::MeteringEvidence);
    }
    ops.set_head(P, 6);
    cursor(&mem, SEALER, 5);
    cursor(&mem, RECLAIM_CONSUMER, 5);
    // the trim passes the other classes and holds at the first unread evidence
    assert_eq!(trim(&mem, &r, NOW), 3);
    assert_eq!(retained(&mem), vec![4, 5]);
    let (a, log) = crate::exec::tests::captured(|| {
        ops.dispatch(&tick_request(
            OP_CONSUMER_READ,
            *c.scope(),
            &serde_json::json!({"consumer": METERING, "classes": ["metering.evidence"], "limit": 100,
                "max_bytes": 1_048_576}),
        ))
    });
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    let answer: nv_stx_mgmt_api::provider_records::ConsumerReadAnswer =
        serde_json::from_slice(&a.body).unwrap();
    assert!(answer.partitions.iter().all(|p| !p.feed_gap));
    let page = answer.partitions.iter().find(|p| p.partition == P).unwrap();
    assert_eq!((page.acked_order, page.through, page.more), (0, 5, false));
    assert_eq!(
        page.events
            .iter()
            .map(|e| (e.commit_order, e.class.as_str()))
            .collect::<Vec<_>>(),
        vec![(4, "metering.evidence"), (5, "metering.evidence")]
    );
    let warns: Vec<_> = log
        .lines()
        .filter(|l| l.contains("class-held consumer resumes"))
        .collect();
    assert_eq!(warns.len(), 1, "{log}");
    assert!(
        warns[0].starts_with("WARN")
            && warns[0].contains("cp023.metering")
            && warns[0].contains(&format!("partition={P} "))
            && warns[0].contains("skipped_from=1 skipped_through=3 first_retained=4"),
        "{log}"
    );
    // CP-023 acks the page's end; the trim then removes the evidence it read
    let a = ops.dispatch(&tick_request(
        OP_CONSUMER_ACK,
        *c.scope(),
        &serde_json::json!({"consumer": METERING, "partition": P, "order": 5}),
    ));
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    assert_eq!(trim(&mem, &r, NOW), 2);
    assert!(retained(&mem).is_empty());
}

/// S4.20 review H1 DENY (the gap semantics stay for everyone else): in the same layout (evidence at 4 and 5 retained,
/// 1..=3 trimmed), a consumer outside the trim's class-held set, and the held consumer itself when its read is not
/// narrowed to its one class, are still answered `feed_gap` with no events and the cursor where it was.
#[test]
fn s420_h1_deny_a_consumer_the_trim_does_not_class_hold_still_meets_the_feed_gap() {
    use crate::scc_metadata::provider_records::{CheckedRead, read_pages};
    let mem = Mem::default();
    let c = ctx();
    for o in 4..=5 {
        event_of(&mem, o, OLD, EventClass::MeteringEvidence);
    }
    let read = |consumer: &'static str, classes: Vec<EventClass>| {
        let r = CheckedRead {
            consumer,
            classes,
            limit: 100,
            max_bytes: 1 << 20,
            start: P,
        };
        block_on(read_pages(&mem, &scope(&c), &r, None)).unwrap()
    };
    // a mandatory consumer that is not class-held (no class filter: every class)
    cursor(&mem, SEALER, 0);
    // the held consumer with a row of every class (the helper writes no class filter) and a read of every class
    cursor(&mem, METERING, 0);
    for (consumer, classes) in [
        (SEALER, vec![EventClass::MeteringEvidence]),
        (SEALER, Vec::new()),
        (METERING, Vec::new()),
    ] {
        let answer = read(consumer, classes);
        let page = answer.partitions.iter().find(|p| p.partition == P).unwrap();
        assert!(page.feed_gap, "{consumer}");
        assert!(page.events.is_empty(), "{consumer}");
        assert_eq!((page.acked_order, page.through), (0, 0), "{consumer}");
    }
    assert_eq!(retained(&mem), vec![4, 5]);
}

/// (S3.9 slice 5b; SEAM-03 owner nv-stx5's condition 1) The `job.requested` feed's consumer holds the trim only while the
/// feed runs. Switch off (no feed, [`Reclaimer::hold_requested`] never called): the consumer is neither registered nor
/// counted, so an old request event every mandatory consumer passed is trimmed. Switch on: the same event waits for the
/// consumer (no row: cursor 0), the trim is held and counted, and once the consumer acks it the trim passes it. A
/// partition with no request event trims as before with the switch on (the consumer holds only its class).
#[test]
fn s39_5b_the_requested_consumer_holds_the_trim_only_while_its_feed_runs() {
    let requested = crate::exec::committed_feed::FeedKind::REQUESTED.consumer;
    // off
    let (mem, r) = (
        Mem::default(),
        Reclaimer::new(Duration::from_secs(1), crate::stamp::tests::ANY),
    );
    assert!(!r.held_consumers().contains(&REQUESTED_HELD));
    event_of(&mem, 1, OLD, EventClass::JobRequested);
    cursor(&mem, SEALER, 1);
    cursor(&mem, RECLAIM_CONSUMER, 1);
    assert_eq!(trim(&mem, &r, NOW), 1);
    assert_eq!(r.trim_held(), 0);
    // on
    let (mem, r) = (
        Mem::default(),
        Reclaimer::new(Duration::from_secs(1), crate::stamp::tests::ANY),
    );
    r.hold_requested();
    assert!(r.held_consumers().contains(&REQUESTED_HELD));
    assert!(r.held_consumers().contains(&HELD[0]), "metering still held");
    event_of(&mem, 1, OLD, EventClass::AuditRequired);
    event_of(&mem, 2, OLD, EventClass::JobRequested);
    event_of(&mem, 3, OLD, EventClass::AuditRequired);
    cursor(&mem, SEALER, 3);
    cursor(&mem, RECLAIM_CONSUMER, 3);
    assert_eq!(trim(&mem, &r, NOW), 1, "up to the unacked request only");
    assert_eq!(retained(&mem), vec![2, 3]);
    assert_eq!(r.trim_held(), 1);
    cursor(&mem, requested, 2);
    assert_eq!(trim(&mem, &r, NOW), 2);
    assert!(retained(&mem).is_empty());
    // on, no request event: trims as before
    let (mem, r) = (
        Mem::default(),
        Reclaimer::new(Duration::from_secs(1), crate::stamp::tests::ANY),
    );
    r.hold_requested();
    event_of(&mem, 1, OLD, EventClass::ObjectCommitted);
    cursor(&mem, SEALER, 1);
    cursor(&mem, RECLAIM_CONSUMER, 1);
    assert_eq!(trim(&mem, &r, NOW), 1);
    assert_eq!(r.trim_held(), 0);
}

/// (S4.19 T3 follow-up, nv-stx8's condition 3) A namespace's `limits.changed` events are trimmed like any class no
/// consumer holds (the trim is per partition and class-blind; the production pass walks every partition, 0 included):
/// acked by the mandatory consumers and older than the window, they go; the metering consumer (no cursor row) never
/// holds them; so the install's events cannot grow the outbox without bound.
#[test]
fn limits_changed_events_are_trimmed_and_never_held_by_the_metering_consumer() {
    let (mem, r) = (
        Mem::default(),
        Reclaimer::new(Duration::from_secs(1), crate::stamp::tests::ANY),
    );
    for o in 1..=2 {
        event_of(&mem, o, OLD, EventClass::LimitsChanged);
    }
    event_of(&mem, 3, NOW, EventClass::LimitsChanged);
    cursor(&mem, SEALER, 3);
    cursor(&mem, RECLAIM_CONSUMER, 3);
    assert_eq!(trim(&mem, &r, NOW), 2);
    // the event inside the window stays until it ages out
    assert_eq!(retained(&mem), vec![3]);
}
