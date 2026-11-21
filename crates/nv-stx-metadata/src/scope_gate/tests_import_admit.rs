//! S4.18 T5-2: the `ImportAdmit` scope (purpose 56; SEAM-03 owner nv-stx5's condition: one deny and one allow test).
//! ALLOW: its own namespace's `0xB0` kind `0x08` ImportRecord point get and insert-if-absent; the fence `0x0F`, a
//! Destination `0x0E`, a bucket-name `0x02` and a bucket `0x03` row read; its own actor's Idempotency `0x0B` row and
//! outbox partition 0. DENY: an overwrite or compare-and-set of `0x08`, any other `0xB0` kind, a write of a read-only
//! family, a fence key with a tail, a range read, a delete, another actor's idempotency row, another partition and
//! another namespace's rows.

use super::*;
use crate::authority::{
    BucketNameKey, BucketRecordKey, CheckpointKey, DestinationKey, IdempotencyRecordKey,
    ImportRecordKey, NamespaceFenceKey, OutboxEventKey, OutboxPartitionHeadKey,
};
use crate::records::backup_import::ImportRecord;
use crate::records::backup_state::Checkpoint;
use crate::records::destination::Destination;
use crate::records::idempotency::IdempotencyRecord;
use crate::records::namespace_fence::NamespaceFence;
use crate::records::outbox::{OutboxEvent, OutboxPartitionHead};
use crate::records::policy_state::{BucketNameEntry, BucketRecord};
use nv_stx_types::id::{BucketId, CheckpointId, CommitId, ImportId, OutboxEventId, PrincipalId};

fn actor() -> PrincipalId {
    PrincipalId::from_bytes([0x5A; 16]).unwrap()
}
fn im_scope(n: u8) -> MetadataScope {
    MetadataScope::for_test_import_admit(
        tenant(),
        ns(n),
        CommitId::from_bytes([0x78; 16]).unwrap(),
        deadline(),
        actor(),
    )
}
fn import_key(s: &MetadataScope) -> Vec<u8> {
    ImportRecordKey {
        import: ImportId::from_bytes([0x1A; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}
fn idem_key(s: &MetadataScope, who: PrincipalId) -> Vec<u8> {
    IdempotencyRecordKey {
        actor_id: *who.as_bytes(),
        idem_key: "0011223344556677".into(),
    }
    .encode(s)
    .unwrap()
}

#[test]
fn t52_import_admit_allow_its_record_insert_and_its_read_set() {
    assert!(restricts(ScopePurpose::ImportAdmit));
    let s = im_scope(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let im = import_key(&s);
    // SEAM-03 INV-MD-02: ALLOW: the 0x08 point get and insert-if-absent
    g.get::<ImportRecord>(&im).unwrap();
    g.put(&im, &ImportRecord::default(), Some(None)).unwrap();
    // ALLOW: the admission's read set, by point get
    g.get::<NamespaceFence>(&NamespaceFenceKey.encode(&s).unwrap())
        .unwrap();
    g.get::<Destination>(
        &DestinationKey {
            dest_id: [0xD1; 16],
        }
        .encode(&s)
        .unwrap(),
    )
    .unwrap();
    g.get::<BucketNameEntry>(
        &BucketNameKey {
            name: b"photos-copy".to_vec(),
        }
        .encode(&s)
        .unwrap(),
    )
    .unwrap();
    g.get::<BucketRecord>(
        &BucketRecordKey {
            bucket: BucketId::from_bytes([0xB1; 16]).unwrap(),
        }
        .encode(&s)
        .unwrap(),
    )
    .unwrap();
    // ALLOW: its actor's idempotency record inserted, partition 0's head by compare-and-set, an event in it inserted
    let own = idem_key(&s, actor());
    g.get::<IdempotencyRecord>(&own).unwrap();
    g.put(&own, &IdempotencyRecord::default(), Some(None))
        .unwrap();
    let head = OutboxPartitionHeadKey { partition: 0 }.encode(&s).unwrap();
    g.get::<OutboxPartitionHead>(&head).unwrap();
    g.put(&head, &OutboxPartitionHead::default(), Some(Some(4)))
        .unwrap();
    g.put(&head, &OutboxPartitionHead::default(), Some(None))
        .unwrap();
    let event = OutboxEventKey {
        partition: 0,
        commit_order: 1,
        event: OutboxEventId::from_bytes([0xE1; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    g.put(&event, &OutboxEvent::default(), Some(None)).unwrap();
}

#[test]
fn t52_import_admit_deny_overwrite_other_kinds_writes_and_other_scopes() {
    let s = im_scope(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let im = import_key(&s);
    // SEAM-03 INV-MD-02: DENY: a plain put, a compare-and-set (an overwrite) and a delete of 0x08; a 0xB0 range read
    scope_violation(
        g.put(&im, &ImportRecord::default(), None),
        "plain put of 0x08",
    );
    scope_violation(
        g.put(&im, &ImportRecord::default(), Some(Some(1))),
        "compare-and-set of 0x08",
    );
    scope_violation(g.delete::<ImportRecord>(&im), "delete of 0x08");
    scope_violation(g.scan_of::<ImportRecord>(), "0x08 range read");
    scope_violation(g.scan(FAMILY_BACKUP_RECORD), "0xB0 range read");
    // SEAM-03 INV-MD-02: DENY: any other 0xB0 kind (a Checkpoint 0x04), read or written
    let ck = CheckpointKey {
        checkpoint: CheckpointId::from_bytes([0xC4; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.get::<Checkpoint>(&ck), "0xB0 kind 0x04 get");
    scope_violation(
        g.put(&ck, &Checkpoint::default(), Some(None)),
        "0xB0 kind 0x04 insert",
    );
    // DENY: the read-only families are never written; the fence is its one key, never a key with a tail
    let fence = NamespaceFenceKey.encode(&s).unwrap();
    scope_violation(
        g.put(&fence, &NamespaceFence::default(), Some(None)),
        "0x0F write",
    );
    let mut fence_tail = fence.clone();
    fence_tail.push(0x01);
    scope_violation(g.get::<NamespaceFence>(&fence_tail), "0x0F key with a tail");
    let dest = DestinationKey {
        dest_id: [0xD1; 16],
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.put(&dest, &Destination::default(), Some(None)),
        "0x0E write",
    );
    let bucket = BucketRecordKey {
        bucket: BucketId::from_bytes([0xB1; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.put(&bucket, &BucketRecord::default(), Some(Some(1))),
        "0x03 write",
    );
    scope_violation(g.scan_of::<BucketRecord>(), "0x03 range read");
    // DENY: another actor's idempotency record, an overwrite of its own, partition 1's head and events
    let other = PrincipalId::from_bytes([0x5B; 16]).unwrap();
    scope_violation(
        g.get::<IdempotencyRecord>(&idem_key(&s, other)),
        "another actor's 0x0B",
    );
    scope_violation(
        g.put(
            &idem_key(&s, actor()),
            &IdempotencyRecord::default(),
            Some(Some(1)),
        ),
        "an overwrite of its 0x0B",
    );
    let head1 = OutboxPartitionHeadKey { partition: 1 }.encode(&s).unwrap();
    scope_violation(g.get::<OutboxPartitionHead>(&head1), "partition 1's head");
    let head0 = OutboxPartitionHeadKey { partition: 0 }.encode(&s).unwrap();
    scope_violation(
        g.put(&head0, &OutboxPartitionHead::default(), None),
        "plain put of partition 0's head",
    );
    // DENY: another namespace's 0x08, read or inserted
    let foreign = import_key(&im_scope(3));
    scope_violation(
        g.get::<ImportRecord>(&foreign),
        "another namespace's 0x08 get",
    );
    scope_violation(
        g.put(&foreign, &ImportRecord::default(), Some(None)),
        "another namespace's 0x08 insert",
    );
    // DENY: the unchecked operations
    scope_violation(g.unchecked(), "unchecked");
}
