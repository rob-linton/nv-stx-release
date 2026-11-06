//! CT-MD-65 (unit half, invalidation stream): SEAM-03 §3.12 "Frontier v1 and stream consistency" (0.3) and §3.16
//! `SubscribeInvalidations`. Each refusal is built by hand from the seam rules, never from the checker's own output,
//! and is paired with the permitted case it differs from. The real-card half (a broker streaming from the real outbox)
//! is NOT_AVAILABLE while the card is held.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_metadata::outbox::{
    ConsumerAction, EventClass, Frontier, InvalidationDelivery, InvalidationEvent, MAX_EVENT_DATA,
    Start, check_batch, on_delivery, start,
};

fn f(orders: &[u64]) -> Frontier {
    Frontier::from_orders(orders.to_vec()).unwrap()
}

fn ev(partition: u16, commit_order: u64, class: EventClass) -> InvalidationEvent {
    InvalidationEvent {
        partition,
        commit_order,
        class,
        data: b"{}".to_vec(),
    }
}

/// PRESERVE: a consistent batch is accepted and the consumer moves to `reached`, including when the class filter
/// skipped commit orders between events and between the last event and `reached`.
#[test]
fn ct_md_65_consistent_batches_with_filtered_skips_are_accepted() {
    let prev = f(&[3, 0, 7]);
    // partition 0: 4 then 9 (5-8 filtered out), reached 12 (10-12 filtered); partition 1: nothing new; partition 2:
    // 8 only
    let events = [
        ev(0, 4, EventClass::RoutingInvalidate),
        ev(2, 8, EventClass::LimitsChanged),
        ev(0, 9, EventClass::RoutingInvalidate),
    ];
    let reached = f(&[12, 0, 8]);
    assert_eq!(
        check_batch(&prev, &prev, &events, &reached),
        Ok(reached.clone())
    );
    // an empty batch that only advances the frontier (every event filtered) is consistent too
    let advanced = f(&[20, 5, 8]);
    assert_eq!(
        check_batch(&reached, &reached, &[], &advanced),
        Ok(advanced)
    );
    // a batch that reaches nothing new is consistent
    assert_eq!(check_batch(&prev, &prev, &[], &prev), Ok(prev.clone()));
}

/// DENY: every way a batch can break the §3.12 rules is a gap, never applied.
#[test]
fn ct_md_65_inconsistent_batches_are_gaps() {
    let prev = f(&[3, 0, 7]);
    let reached = f(&[12, 0, 8]);
    let ok = [ev(0, 4, EventClass::RoutingInvalidate)];
    // the paired control
    assert!(check_batch(&prev, &prev, &ok, &reached).is_ok());

    let cases: Vec<(&str, Frontier, Vec<InvalidationEvent>, Frontier)> = vec![
        // a batch that starts after a lost one: consistent within itself (event 6 lies in (5, 12]), so only the
        // from == previous-reached rule can refuse it
        (
            "from is not the previous reached",
            f(&[5, 0, 7]),
            vec![ev(0, 6, EventClass::RoutingInvalidate)],
            reached.clone(),
        ),
        // an event already read, or replayed at the frontier
        (
            "event at the frontier",
            prev.clone(),
            vec![ev(0, 3, EventClass::RoutingInvalidate)],
            reached.clone(),
        ),
        (
            "event behind the frontier",
            prev.clone(),
            vec![ev(2, 6, EventClass::RoutingInvalidate)],
            reached.clone(),
        ),
        // an event the batch claims it did not reach
        (
            "event beyond reached",
            prev.clone(),
            vec![ev(2, 9, EventClass::RoutingInvalidate)],
            reached.clone(),
        ),
        // order not strictly increasing inside a partition
        (
            "orders out of order",
            prev.clone(),
            vec![
                ev(0, 9, EventClass::RoutingInvalidate),
                ev(0, 4, EventClass::RoutingInvalidate),
            ],
            reached.clone(),
        ),
        (
            "duplicate order",
            prev.clone(),
            vec![
                ev(0, 4, EventClass::RoutingInvalidate),
                ev(0, 4, EventClass::LimitsChanged),
            ],
            reached.clone(),
        ),
        // partition outside the namespace
        (
            "partition >= P",
            prev.clone(),
            vec![ev(3, 1, EventClass::RoutingInvalidate)],
            reached.clone(),
        ),
        // reached behind from in one partition
        ("reached behind from", prev.clone(), vec![], f(&[12, 0, 6])),
        // partition count changed between from and reached
        (
            "partition count changed",
            prev.clone(),
            vec![],
            f(&[12, 0, 8, 0]),
        ),
        // a class the LB stream never carries (object events can carry keys)
        (
            "object.committed on the LB stream",
            prev.clone(),
            vec![ev(0, 4, EventClass::ObjectCommitted)],
            reached.clone(),
        ),
        (
            "metering.evidence on the LB stream",
            prev.clone(),
            vec![ev(0, 4, EventClass::MeteringEvidence)],
            reached.clone(),
        ),
        // data above 16 KiB
        (
            "data above 16 KiB",
            prev.clone(),
            vec![InvalidationEvent {
                data: vec![0; MAX_EVENT_DATA + 1],
                ..ev(0, 4, EventClass::RoutingInvalidate)
            }],
            reached.clone(),
        ),
    ];
    for (name, from, events, reached) in cases {
        assert!(
            check_batch(&prev, &from, &events, &reached).is_err(),
            "{name} was accepted"
        );
    }
    // data at exactly 16 KiB is accepted (the bound, paired)
    let at = InvalidationEvent {
        data: vec![0; MAX_EVENT_DATA],
        ..ev(0, 4, EventClass::RoutingInvalidate)
    };
    assert!(check_batch(&prev, &prev, &[at], &reached).is_ok());
}

/// PRESERVE and RESET: the adapter streams from a `from` inside `[floor, heads]`; a backlog overflow, a `from` behind
/// the retained floor or ahead of the head, or a partition-count mismatch resets to the heads.
#[test]
fn ct_md_65_subscription_start_reads_or_resets_to_the_heads() {
    let floor = f(&[2, 0, 5]);
    let heads = f(&[40, 3, 9]);
    // permitted: inside the retained range, at the floor, and at the heads
    assert_eq!(start(&f(&[10, 1, 7]), &floor, &heads, false), Start::Read);
    assert_eq!(start(&floor, &floor, &heads, false), Start::Read);
    assert_eq!(start(&heads, &floor, &heads, false), Start::Read);
    let reset = Start::Reset(heads.clone());
    // backlog overflow
    assert_eq!(start(&f(&[10, 1, 7]), &floor, &heads, true), reset);
    // behind the retained outbox in one partition (the MD_FEED_GAP condition)
    assert_eq!(start(&f(&[10, 1, 4]), &floor, &heads, false), reset);
    // ahead of the head (a forged or foreign position)
    assert_eq!(start(&f(&[10, 4, 7]), &floor, &heads, false), reset);
    // another partition count
    assert_eq!(start(&f(&[10, 1]), &floor, &heads, false), reset);
    assert_eq!(
        start(&Frontier::new(1).unwrap(), &floor, &heads, false),
        reset
    );
}

/// D36 (P = 256, `OUTBOX_PARTITIONS`): a frontier at the Frontier v1 maximum streams like any other, across its first
/// and last partitions; a position stored under the old P = 16 is refused against P = 256 heads and resets to them,
/// never reads as complete; one partition more than the maximum is no frontier.
#[test]
fn ct_md_65_a_256_partition_frontier_streams_and_a_16_partition_position_resets() {
    let p = usize::from(nv_stx_metadata::authority::OUTBOX_PARTITIONS);
    assert_eq!(p, 256, "the stand-in under test");
    let at = |pairs: &[(usize, u64)]| {
        let mut o = vec![0u64; p];
        for &(i, v) in pairs {
            o[i] = v;
        }
        f(&o)
    };
    let floor = Frontier::new(256).unwrap();
    let heads = at(&[(0, 5), (255, 7)]);
    // PRESERVE: from the floor, a batch over partitions 0 and 255 is consistent
    assert_eq!(start(&floor, &floor, &heads, false), Start::Read);
    let reached = at(&[(0, 2), (255, 1)]);
    let events = [
        ev(0, 1, EventClass::RoutingInvalidate),
        ev(255, 1, EventClass::LimitsChanged),
        ev(0, 2, EventClass::RoutingInvalidate),
    ];
    assert_eq!(
        check_batch(&floor, &floor, &events, &reached),
        Ok(reached.clone())
    );
    // DENY: an event in the last partition beyond its `reached` is a gap, never applied
    assert!(
        check_batch(
            &floor,
            &floor,
            &[ev(255, 2, EventClass::LimitsChanged)],
            &at(&[(255, 1)])
        )
        .is_err()
    );
    // RESET: a P = 16 position (an old LB subscription) against P = 256 heads, whatever its orders
    assert_eq!(
        start(&f(&[0; 16]), &floor, &heads, false),
        Start::Reset(heads.clone())
    );
    assert_eq!(
        start(&f(&[5; 16]), &floor, &heads, false),
        Start::Reset(heads.clone())
    );
    // a batch whose positions carry another P is a gap, never applied
    assert!(check_batch(&f(&[0; 16]), &f(&[0; 16]), &[], &reached).is_err());
    // the Frontier v1 bound
    assert!(Frontier::new(257).is_none());
    assert!(Frontier::from_orders(vec![0; 257]).is_none());
}

/// The consumer's action (owner ruling on #220). A consistent batch advances and keeps hints and limit terms. A gap
/// and a `ResetRequired` both drop hints and limit terms, so no limit term is enforced until `LookupLimits` is re-read.
/// The reset resubscribes from `resume_from`, the gap from the last good position.
#[test]
fn ct_md_65_reset_drops_limit_terms_like_a_gap_and_a_consistent_batch_advances() {
    let prev = f(&[3, 0, 7]);
    let reached = f(&[12, 0, 8]);
    // PRESERVE: a consistent batch carrying a limits.changed event advances; nothing is dropped
    let ok = InvalidationDelivery::Batch {
        from: prev.clone(),
        events: vec![ev(2, 8, EventClass::LimitsChanged)],
        reached: reached.clone(),
    };
    let a = on_delivery(&prev, &ok);
    assert_eq!(a, ConsumerAction::Advance(reached.clone()));
    assert!(!a.drops_hints_and_limit_terms());
    // DENY 1: a gap drops hints and limit terms and resubscribes from the last good position
    let gap = InvalidationDelivery::Batch {
        from: f(&[5, 0, 7]),
        events: vec![ev(0, 6, EventClass::RoutingInvalidate)],
        reached: reached.clone(),
    };
    let g = on_delivery(&prev, &gap);
    assert_eq!(g, ConsumerAction::DropAndResubscribe { from: prev.clone() });
    assert!(g.drops_hints_and_limit_terms());
    // DENY 2: ResetRequired never just jumps to resume_from with the old limit terms in force; it drops them as for
    // a gap and resubscribes from resume_from
    let heads = f(&[40, 3, 9]);
    let r = on_delivery(
        &prev,
        &InvalidationDelivery::ResetRequired {
            resume_from: heads.clone(),
        },
    );
    assert_eq!(r, ConsumerAction::DropAndResubscribe { from: heads });
    assert!(r.drops_hints_and_limit_terms());
}
