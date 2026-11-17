//! S4.20 slice 1 (SEAM-03 owner nv-stx5's ruling Q2): the `LbAdapter` scope of the LB adapter's one write,
//! `AppendMeterCheckpoint`, built by `MetadataScope::for_lb_meter_append`. Its table is the hand-written
//! `LB_METER_ALLOWS` of the parent test; here one allow and one deny per key rule, each refusal `MD_SCOPE_VIOLATION`
//! before the store is asked (so nothing is written):
//! - ALLOW: partition 0's head read and moved by compare-and-set, an event inserted there, the own producer's 0x0B row
//!   read and inserted, NsPolicy stripe 0 read.
//! - DENY: another partition; an event or 0x0B overwrite; a plain head put; another producer's 0x0B; another family
//!   (ObjectHead 0x10, BucketRecord 0x03); another stripe or a stripe write; any scan; a 0x70 delete (and every other
//!   delete); a marker; the unchecked operations; another namespace's rows.

use super::*;
use crate::authority::{IdempotencyRecordKey, PolicyStripeKey, StripeScope};
use crate::records::idempotency::IdempotencyRecord;
use crate::records::publication::PolicyStripe;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{CommitId, ProducerId};

fn producer(b: u8) -> ProducerId {
    ProducerId::from_bytes([b; 16]).unwrap()
}

fn meter(n: u8) -> MetadataScope {
    MetadataScope::for_lb_meter_append(
        NamespaceScope {
            tenant: tenant(),
            namespace: ns(n),
        },
        producer(0x4D),
        deadline(),
        CommitId::from_bytes([0x77; 16]).unwrap(),
    )
}

fn idem(p: u8, s: &MetadataScope) -> Vec<u8> {
    IdempotencyRecordKey {
        actor_id: [p; 16],
        idem_key: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
    }
    .encode(s)
    .unwrap()
}

fn head(p: u16, s: &MetadataScope) -> Vec<u8> {
    OutboxPartitionHeadKey { partition: p }.encode(s).unwrap()
}

fn event(p: u16, s: &MetadataScope) -> Vec<u8> {
    OutboxEventKey {
        partition: p,
        commit_order: 1,
        event: OutboxEventId::from_bytes([0xE1; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}

fn stripe(n: u16, s: &MetadataScope) -> Vec<u8> {
    PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: n,
    }
    .encode(s)
    .unwrap()
}

#[test]
fn s420_the_meter_scope_is_self_marked_and_names_its_producer() {
    let s = meter(2);
    assert_eq!(s.purpose(), ScopePurpose::LbAdapter);
    assert_eq!(s.meter_producer(), Some(&producer(0x4D)));
    assert!(s.self_marked_commit().is_some());
    assert!(s.profile_actor().is_none());
    assert!(restricts(ScopePurpose::LbAdapter));
}

#[test]
fn s420_allow_an_append_reaches_partition_0_its_own_0x0b_and_stripe_0() {
    let s = meter(2);
    let mut g = ScopeGate::new(&s).unwrap();
    g.get::<OutboxPartitionHead>(&head(0, &s)).unwrap();
    g.put(&head(0, &s), &OutboxPartitionHead::default(), Some(None))
        .unwrap();
    g.put(&head(0, &s), &OutboxPartitionHead::default(), Some(Some(4)))
        .unwrap();
    g.put(&event(0, &s), &OutboxEvent::default(), Some(None))
        .unwrap();
    g.get::<IdempotencyRecord>(&idem(0x4D, &s)).unwrap();
    g.put(&idem(0x4D, &s), &IdempotencyRecord::default(), Some(None))
        .unwrap();
    g.get::<PolicyStripe>(&stripe(0, &s)).unwrap();
}

#[test]
fn s420_deny_every_key_outside_the_append() {
    let s = meter(2);
    let mut g = ScopeGate::new(&s).unwrap();
    // another partition
    scope_violation(
        g.get::<OutboxPartitionHead>(&head(1, &s)),
        "partition 1 head",
    );
    scope_violation(
        g.put(&head(1, &s), &OutboxPartitionHead::default(), Some(None)),
        "partition 1 head write",
    );
    scope_violation(
        g.put(&event(7, &s), &OutboxEvent::default(), Some(None)),
        "partition 7 event",
    );
    // overwrites
    scope_violation(
        g.put(&event(0, &s), &OutboxEvent::default(), None),
        "event plain put",
    );
    scope_violation(
        g.put(&event(0, &s), &OutboxEvent::default(), Some(Some(1))),
        "event overwrite",
    );
    scope_violation(
        g.put(&head(0, &s), &OutboxPartitionHead::default(), None),
        "plain head put",
    );
    scope_violation(
        g.put(&idem(0x4D, &s), &IdempotencyRecord::default(), None),
        "0x0B plain put",
    );
    scope_violation(
        g.put(
            &idem(0x4D, &s),
            &IdempotencyRecord::default(),
            Some(Some(2)),
        ),
        "0x0B overwrite",
    );
    // another producer's 0x0B
    scope_violation(
        g.get::<IdempotencyRecord>(&idem(0x4E, &s)),
        "another producer's 0x0B get",
    );
    scope_violation(
        g.put(&idem(0x4E, &s), &IdempotencyRecord::default(), Some(None)),
        "another producer's 0x0B insert",
    );
    // another family
    let head_key = ObjectHeadKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.get::<ObjectHead>(&head_key), "ObjectHead get");
    scope_violation(
        g.put(&head_key, &ObjectHead::default(), Some(None)),
        "ObjectHead insert",
    );
    let bucket = BucketRecordKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.get::<BucketRecord>(&bucket), "BucketRecord get");
    // another stripe, and a stripe write
    scope_violation(g.get::<PolicyStripe>(&stripe(1, &s)), "NsPolicy stripe 1");
    scope_violation(
        g.put(&stripe(0, &s), &PolicyStripe::default(), Some(Some(1))),
        "NsPolicy stripe write",
    );
    // scans, deletes, marker, unchecked
    scope_violation(g.scan(0x70), "outbox range read");
    scope_violation(g.scan(0x0B), "0x0B range read");
    scope_violation(g.get::<OutboxEvent>(&event(0, &s)), "outbox event read");
    scope_violation(g.delete::<OutboxEvent>(&event(0, &s)), "0x70 delete");
    scope_violation(
        g.delete::<IdempotencyRecord>(&idem(0x4D, &s)),
        "0x0B delete",
    );
    scope_violation(g.delete::<OutboxPartitionHead>(&head(0, &s)), "0x71 delete");
    scope_violation(g.marker(&standalone()), "commit marker");
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
    scope_violation(refuse_grant_scope(&s), "resolve / read snapshot");
    // another namespace's rows of the same producer and partition
    let other = meter(3);
    scope_violation(
        g.get::<IdempotencyRecord>(&idem(0x4D, &other)),
        "another namespace's 0x0B",
    );
    scope_violation(
        g.put(&event(0, &other), &OutboxEvent::default(), Some(None)),
        "another namespace's partition 0 event",
    );
    scope_violation(
        g.get::<PolicyStripe>(&stripe(0, &other)),
        "another namespace's stripe 0",
    );
}

/// DENY: an `LbAdapter` scope with no producer (the purpose forged without the door) reaches no 0x0B row at all.
#[test]
fn s420_deny_an_lb_adapter_scope_without_a_producer_reaches_no_0x0b() {
    let forged = scope(ScopePurpose::LbAdapter, 2);
    let g = ScopeGate::new(&forged).unwrap();
    scope_violation(
        g.get::<IdempotencyRecord>(&idem(0x4D, &forged)),
        "0x0B with no producer",
    );
}
