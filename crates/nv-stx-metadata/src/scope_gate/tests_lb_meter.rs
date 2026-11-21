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

// S4.21 task 5 (SEAM-03 co-owner nv-stx's conditions (a)-(d) of 17 November 2026): the retention bound's guarded
// point delete. ALLOW: an own meter row this transaction read, beside its own append's insert. DENY: every other
// delete, each on a gate primed exactly as the ALLOW case (so the refusal is the one rule under test).

/// The own producer's `0x0B` key of checkpoint `n` (a 64-hex meter key; the gate does not see which seq it names).
fn meter_key(p: u8, n: u8, s: &MetadataScope) -> Vec<u8> {
    IdempotencyRecordKey {
        actor_id: [p; 16],
        idem_key: format!("{n:02x}").repeat(32),
    }
    .encode(s)
    .unwrap()
}

/// A stored meter checkpoint row of `actor` under `operation` (a body that passes its own codec).
fn row(actor: u8, operation: &str) -> IdempotencyRecord {
    let meter = operation == crate::records::idempotency::METER_CHECKPOINT_OPERATION;
    IdempotencyRecord {
        actor_id: vec![actor; 16],
        key_fingerprint: vec![0xA5; if meter { 32 } else { 8 }],
        binding_digest: vec![0xB6; 32],
        operation: operation.into(),
        status: 200,
        etag_revision: None,
        commit_id: vec![0x77; 16],
        audit_event_id: vec![0xE1; 16],
        audit_partition: 0,
        audit_commit_order: 1,
        committed_unix_ms: 1_800_000_000_000,
        resource_id: Vec::new(),
        answer: Vec::new(),
    }
}

fn meter_row(actor: u8) -> IdempotencyRecord {
    row(
        actor,
        crate::records::idempotency::METER_CHECKPOINT_OPERATION,
    )
}

/// A meter gate that point-read checkpoint 1's own row (a meter row of `stored`'s body, or absent) and inserted
/// checkpoint 2's own row, as `meter_append::stage` does on the Committed path of seq 2.
fn primed(s: &MetadataScope, stored: Option<IdempotencyRecord>) -> ScopeGate {
    let mut g = ScopeGate::new(s).unwrap();
    let prior = meter_key(0x4D, 1, s);
    g.get::<IdempotencyRecord>(&prior).unwrap();
    let got = stored.map(|record| Versioned {
        record,
        revision: 1,
    });
    g.read::<IdempotencyRecord>(&prior, got.as_ref());
    let next = meter_key(0x4D, 2, s);
    g.get::<IdempotencyRecord>(&next).unwrap();
    g.read::<IdempotencyRecord>(&next, None);
    g.put(&next, &meter_row(0x4D), Some(None)).unwrap();
    g
}

#[test]
fn s421_allow_the_retention_bound_deletes_a_read_own_meter_row_beside_the_insert() {
    let s = meter(2);
    let mut g = primed(&s, Some(meter_row(0x4D)));
    g.delete::<IdempotencyRecord>(&meter_key(0x4D, 1, &s))
        .unwrap();
}

#[test]
fn s421_deny_every_other_0x0b_delete_under_the_meter_scope() {
    let s = meter(2);
    let own_prior = || meter_key(0x4D, 1, &s);
    // another producer's row, whatever the request names (the gate's producer is the scope's)
    scope_violation(
        primed(&s, Some(meter_row(0x4D))).delete::<IdempotencyRecord>(&meter_key(0x4E, 1, &s)),
        "another producer's 0x0B delete",
    );
    // another namespace's row of the same producer
    scope_violation(
        primed(&s, Some(meter_row(0x4D))).delete::<IdempotencyRecord>(&meter_key(
            0x4D,
            1,
            &meter(3),
        )),
        "another namespace's 0x0B delete",
    );
    // the stored row under the own key names another operation, or another actor
    scope_violation(
        primed(&s, Some(row(0x4D, "s3.put_object"))).delete::<IdempotencyRecord>(&own_prior()),
        "a non-METER_CHECKPOINT 0x0B row",
    );
    scope_violation(
        primed(&s, Some(meter_row(0x4E))).delete::<IdempotencyRecord>(&own_prior()),
        "a row whose body names another actor",
    );
    // absent (read as None), or an own key this transaction never read
    scope_violation(
        primed(&s, None).delete::<IdempotencyRecord>(&own_prior()),
        "an absent row",
    );
    scope_violation(
        primed(&s, Some(meter_row(0x4D))).delete::<IdempotencyRecord>(&meter_key(0x4D, 3, &s)),
        "an own row not read here",
    );
    // the row this transaction just inserted
    scope_violation(
        primed(&s, Some(meter_row(0x4D))).delete::<IdempotencyRecord>(&meter_key(0x4D, 2, &s)),
        "the append's own new row",
    );
    // a range: the producer's prefix, the family's prefix, and the 0x0B range read
    let producer_prefix = {
        let mut k = meter_key(0x4D, 1, &s);
        k.truncate(k.len() - 66);
        k
    };
    let family_prefix = {
        let mut k = producer_prefix.clone();
        k.truncate(k.len() - 16);
        k
    };
    assert_eq!(family_prefix.last(), Some(&FAMILY_IDEMPOTENCY));
    let mut g = primed(&s, Some(meter_row(0x4D)));
    scope_violation(
        g.delete::<IdempotencyRecord>(&producer_prefix),
        "a producer-prefix delete",
    );
    scope_violation(
        g.delete::<IdempotencyRecord>(&family_prefix),
        "a family-prefix delete",
    );
    scope_violation(g.scan(0x0B), "a 0x0B range read");
    // another family, on the same primed gate
    scope_violation(g.delete::<OutboxEvent>(&event(0, &s)), "a 0x70 delete");
    scope_violation(
        g.delete::<OutboxPartitionHead>(&head(0, &s)),
        "a 0x71 delete",
    );
    scope_violation(g.delete::<PolicyStripe>(&stripe(0, &s)), "a 0x05 delete");
    // no insert in this transaction (a Duplicate, or a refused append): the read row stays
    let mut bare = ScopeGate::new(&s).unwrap();
    bare.get::<IdempotencyRecord>(&own_prior()).unwrap();
    let got = Versioned {
        record: meter_row(0x4D),
        revision: 1,
    };
    bare.read::<IdempotencyRecord>(&own_prior(), Some(&got));
    scope_violation(
        bare.delete::<IdempotencyRecord>(&own_prior()),
        "a delete with no insert",
    );
    // an insert of a non-meter row does not open the delete
    let next = meter_key(0x4D, 2, &s);
    bare.put(&next, &row(0x4D, "s3.put_object"), Some(None))
        .unwrap();
    scope_violation(
        bare.delete::<IdempotencyRecord>(&own_prior()),
        "a delete beside a non-meter insert",
    );
    // and the allow case still works after all of these
    primed(&s, Some(meter_row(0x4D)))
        .delete::<IdempotencyRecord>(&own_prior())
        .unwrap();
}

/// DENY: outside the `LbAdapter` scope no restricted purpose admits a `0x0B` delete, not even of its own actor's row
/// read in the same transaction beside an insert (the namespace profile scope, primed as the meter gate is).
#[test]
fn s421_deny_a_0x0b_delete_outside_the_meter_scope() {
    use nv_stx_types::id::PrincipalId;
    for purpose in [
        ScopePurpose::NamespaceProfileAdmin,
        ScopePurpose::RoleBindingAdmin,
        ScopePurpose::BackupPolicyAdmin,
        ScopePurpose::LimitsAdmin,
        ScopePurpose::FeedDelivery,
        ScopePurpose::OutboxScan,
        ScopePurpose::MeteringReconcile,
        ScopePurpose::NamespaceAuthzRead,
    ] {
        assert!(
            !family_admitted(purpose, DomainClass::Namespace, FAMILY_IDEMPOTENCY, Delete),
            "{purpose:?}"
        );
    }
    let s = MetadataScope::for_test_namespace_profile_as(
        tenant(),
        ns(2),
        CommitId::from_bytes([0x77; 16]).unwrap(),
        deadline(),
        PrincipalId::from_bytes([0x4D; 16]).unwrap(),
    );
    let mut g = ScopeGate::new(&s).unwrap();
    let prior = meter_key(0x4D, 1, &s);
    g.get::<IdempotencyRecord>(&prior).unwrap();
    let got = Versioned {
        record: meter_row(0x4D),
        revision: 1,
    };
    g.read::<IdempotencyRecord>(&prior, Some(&got));
    g.put(&meter_key(0x4D, 2, &s), &meter_row(0x4D), Some(None))
        .unwrap();
    scope_violation(
        g.delete::<IdempotencyRecord>(&prior),
        "a profile scope's own 0x0B delete",
    );
}
