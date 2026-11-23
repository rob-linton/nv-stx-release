//! S4.18 T4-1b: the `RestoreAdmin` scope (purpose 55), each case through the real `ScopeGate`. ALLOW: its own
//! namespace's `0xB0` kinds `0x06` RestoreRecord and `0x0D` RestoreHead by point get, insert-if-absent or
//! compare-and-set at the revision read; point gets of `0x01`, `0x03`, `0x04` and Destination `0x0E`; its own actor's
//! Idempotency `0x0B` rows and outbox partition 0 inserted. DENY: range reads, plain puts, deletes, writes of the
//! read-only kinds, any other `0xB0` kind, another namespace's rows, another actor's record, markers and other families.

use super::*;
use crate::authority::{
    BackupCoverageKey, BackupKeyDependencyKey, BackupPolicyKey, BackupStateKey, CheckpointKey,
    DestinationKey, IdempotencyRecordKey, NamespaceSecurityProfileKey, OutboxEventKey,
    OutboxPartitionHeadKey, RestoreHeadKey, RestoreRecordKey,
};
use crate::records::backup::{BackupCoverage, BackupKeyDependency};
use crate::records::backup_policy::BackupPolicy;
use crate::records::backup_state::{BackupState, Checkpoint};
use crate::records::destination::Destination;
use crate::records::idempotency::IdempotencyRecord;
use crate::records::namespace_security_profile::NamespaceSecurityProfile;
use crate::records::outbox::{OutboxEvent, OutboxPartitionHead};
use crate::records::restore::{RestoreHead, RestoreRecord};
use nv_stx_types::id::{
    BackupPolicyId, CheckpointId, CommitId, OutboxEventId, PrincipalId, RestoreId,
};

fn actor() -> PrincipalId {
    PrincipalId::from_bytes([0x5A; 16]).unwrap()
}
fn ra_scope(n: u8, actor: Option<PrincipalId>) -> MetadataScope {
    MetadataScope::for_test_restore_admin(
        tenant(),
        ns(n),
        CommitId::from_bytes([0x78; 16]).unwrap(),
        deadline(),
        actor,
    )
}
fn record_key(s: &MetadataScope) -> Vec<u8> {
    RestoreRecordKey {
        restore: RestoreId::from_bytes([0xD6; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}
fn head_key(s: &MetadataScope, n: u8) -> Vec<u8> {
    RestoreHeadKey { namespace: ns(n) }.encode(s).unwrap()
}
fn state_key(s: &MetadataScope) -> Vec<u8> {
    BackupStateKey {
        policy: BackupPolicyId::from_bytes([0xB1; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}
fn ck_key(s: &MetadataScope) -> Vec<u8> {
    CheckpointKey {
        checkpoint: CheckpointId::from_bytes([0xC4; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}
fn policy_key(s: &MetadataScope) -> Vec<u8> {
    BackupPolicyKey {
        policy: BackupPolicyId::from_bytes([0xB1; 16]).unwrap(),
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
fn versioned<R>(record: R, revision: u64) -> Versioned<R> {
    Versioned { record, revision }
}

#[test]
fn t41_ra_allow_own_namespace_restore_record_insert_and_cas() {
    assert!(restricts(ScopePurpose::RestoreAdmin));
    let s = ra_scope(2, Some(actor()));
    let rec = record_key(&s);
    // SEAM-03 INV-MD-02: ALLOW: a 0xB0/0x06 point get, an insert-if-absent and a compare-and-set
    let mut g = ScopeGate::new(&s).unwrap();
    g.get::<RestoreRecord>(&rec).unwrap();
    g.put(&rec, &RestoreRecord::default(), Some(None)).unwrap();
    g.put(&rec, &RestoreRecord::default(), Some(Some(2)))
        .unwrap();
    // SEAM-03 INV-MD-02: ALLOW: insert-if-absent of a record this transaction read absent (the create)
    let mut g = ScopeGate::new(&s).unwrap();
    g.read::<RestoreRecord>(&rec, None);
    g.put(&rec, &RestoreRecord::default(), Some(None)).unwrap();
    // SEAM-03 INV-MD-02: ALLOW: compare-and-set at the revision this transaction read (the abort)
    let mut g = ScopeGate::new(&s).unwrap();
    g.read::<RestoreRecord>(&rec, Some(&versioned(RestoreRecord::default(), 4)));
    g.put(&rec, &RestoreRecord::default(), Some(Some(4)))
        .unwrap();
    // SEAM-03 INV-MD-02: DENY: an insert over a record read present, or a compare-and-set at a stale revision
    scope_violation(
        g.put(&rec, &RestoreRecord::default(), Some(None)),
        "insert-if-absent over an existing 0x06",
    );
    scope_violation(
        g.put(&rec, &RestoreRecord::default(), Some(Some(3))),
        "compare-and-set of 0x06 at a stale revision",
    );
}

#[test]
fn t41_ra_allow_own_namespace_restore_head_cas() {
    let s = ra_scope(2, Some(actor()));
    let head = head_key(&s, 2);
    // SEAM-03 INV-MD-02: ALLOW: the head read absent then inserted (a namespace's first restore)
    let mut g = ScopeGate::new(&s).unwrap();
    g.get::<RestoreHead>(&head).unwrap();
    g.read::<RestoreHead>(&head, None);
    g.put(&head, &RestoreHead::default(), Some(None)).unwrap();
    // SEAM-03 INV-MD-02: ALLOW: the head read at revision 5 and moved by compare-and-set at 5
    let mut g = ScopeGate::new(&s).unwrap();
    g.read::<RestoreHead>(&head, Some(&versioned(RestoreHead::default(), 5)));
    g.put(&head, &RestoreHead::default(), Some(Some(5)))
        .unwrap();
    // SEAM-03 INV-MD-02: DENY: the head moved at another revision than read
    scope_violation(
        g.put(&head, &RestoreHead::default(), Some(Some(6))),
        "compare-and-set of 0x0D at another revision",
    );
    // SEAM-03 INV-MD-02: ALLOW: point gets of the policy, the state, the checkpoint and the destination
    let mut g = ScopeGate::new(&s).unwrap();
    g.get::<BackupPolicy>(&policy_key(&s)).unwrap();
    g.get::<BackupState>(&state_key(&s)).unwrap();
    g.get::<Checkpoint>(&ck_key(&s)).unwrap();
    let dest = DestinationKey {
        dest_id: [0xD1; 16],
    }
    .encode(&s)
    .unwrap();
    g.get::<Destination>(&dest).unwrap();
    // SEAM-03 INV-MD-02: ALLOW: its actor's record inserted, partition 0's head moved and an event in it inserted
    let own = idem_key(&s, actor());
    g.get::<IdempotencyRecord>(&own).unwrap();
    g.put(&own, &IdempotencyRecord::default(), Some(None))
        .unwrap();
    let ph = OutboxPartitionHeadKey { partition: 0 }.encode(&s).unwrap();
    g.get::<OutboxPartitionHead>(&ph).unwrap();
    g.put(&ph, &OutboxPartitionHead::default(), Some(Some(4)))
        .unwrap();
    let event = |partition| {
        OutboxEventKey {
            partition,
            commit_order: 1,
            event: OutboxEventId::from_bytes([0xE1; 16]).unwrap(),
        }
        .encode(&s)
        .unwrap()
    };
    g.put(&event(0), &OutboxEvent::default(), Some(None))
        .unwrap();
    // SEAM-03 INV-MD-02: DENY: another actor's record, an overwrite of its own, another partition's event, a marker
    let other = PrincipalId::from_bytes([0x5B; 16]).unwrap();
    scope_violation(
        g.get::<IdempotencyRecord>(&idem_key(&s, other)),
        "another actor's 0x0B",
    );
    scope_violation(
        g.put(&own, &IdempotencyRecord::default(), Some(Some(1))),
        "an overwrite of its 0x0B",
    );
    scope_violation(
        g.put(&event(1), &OutboxEvent::default(), Some(None)),
        "partition 1's event",
    );
    scope_violation(g.unchecked(), "unchecked");
    // SEAM-03 INV-MD-02: DENY: a scope with no actor reaches no 0x0B row
    let none = ra_scope(2, None);
    scope_violation(
        ScopeGate::new(&none)
            .unwrap()
            .get::<IdempotencyRecord>(&idem_key(&none, actor())),
        "0x0B with no actor",
    );
}

#[test]
fn t41_ra_deny_another_namespaces_row() {
    let s = ra_scope(2, Some(actor()));
    let mut g = ScopeGate::new(&s).unwrap();
    let foreign = ra_scope(3, Some(actor()));
    // SEAM-03 INV-MD-02: DENY: namespace 3's restore record and head, read, inserted or compare-and-set
    let rec = record_key(&foreign);
    scope_violation(g.get::<RestoreRecord>(&rec), "another namespace's 0x06 get");
    scope_violation(
        g.put(&rec, &RestoreRecord::default(), Some(None)),
        "another namespace's 0x06 insert",
    );
    let head = head_key(&foreign, 3);
    scope_violation(g.get::<RestoreHead>(&head), "another namespace's 0x0D get");
    scope_violation(
        g.put(&head, &RestoreHead::default(), Some(Some(1))),
        "another namespace's 0x0D compare-and-set",
    );
    // SEAM-03 INV-MD-02: DENY: namespace 3's policy, state and checkpoint, read
    scope_violation(
        g.get::<BackupPolicy>(&policy_key(&foreign)),
        "another namespace's 0x01",
    );
    scope_violation(
        g.get::<BackupState>(&state_key(&foreign)),
        "another namespace's 0x03",
    );
    scope_violation(
        g.get::<Checkpoint>(&ck_key(&foreign)),
        "another namespace's 0x04",
    );
}

#[test]
fn t41_ra_deny_range_scan() {
    let s = ra_scope(2, Some(actor()));
    let g = ScopeGate::new(&s).unwrap();
    // SEAM-03 INV-MD-02: DENY: a range read of its own kinds (typed or by family) or of another family
    scope_violation(g.scan_of::<RestoreRecord>(), "range read of 0xB0 kind 0x06");
    scope_violation(g.scan_of::<RestoreHead>(), "range read of 0xB0 kind 0x0D");
    scope_violation(g.scan_of::<BackupState>(), "range read of 0xB0 kind 0x03");
    scope_violation(g.scan(FAMILY_BACKUP_RECORD), "range read of 0xB0");
    scope_violation(g.scan(0xC0), "0xC0 range read");
}

#[test]
fn t41_ra_deny_plain_put() {
    let s = ra_scope(2, Some(actor()));
    let mut g = ScopeGate::new(&s).unwrap();
    let (rec, head) = (record_key(&s), head_key(&s, 2));
    // SEAM-03 INV-MD-02: DENY: a plain put of 0x06 or 0x0D, read first or not
    scope_violation(
        g.put(&rec, &RestoreRecord::default(), None),
        "plain put of 0xB0 kind 0x06",
    );
    scope_violation(
        g.put(&head, &RestoreHead::default(), None),
        "plain put of 0xB0 kind 0x0D",
    );
    g.read::<RestoreHead>(&head, Some(&versioned(RestoreHead::default(), 2)));
    scope_violation(
        g.put(&head, &RestoreHead::default(), None),
        "plain put of a read 0xB0 kind 0x0D",
    );
}

#[test]
fn t41_ra_deny_delete() {
    let s = ra_scope(2, Some(actor()));
    let mut g = ScopeGate::new(&s).unwrap();
    // SEAM-03 INV-MD-02: DENY: a delete of a restore record or head (an abort moves the record, never removes it)
    scope_violation(g.delete::<RestoreRecord>(&record_key(&s)), "delete of 0x06");
    scope_violation(g.delete::<RestoreHead>(&head_key(&s, 2)), "delete of 0x0D");
    scope_violation(g.delete::<Checkpoint>(&ck_key(&s)), "delete of 0x04");
}

#[test]
fn t41_ra_deny_write_of_0x03_0x04() {
    let s = ra_scope(2, Some(actor()));
    let mut g = ScopeGate::new(&s).unwrap();
    // SEAM-03 INV-MD-02: DENY: the policy, state and checkpoint are read only, inserted or compare-and-set
    for (what, r) in [
        (
            "0x03 insert",
            g.put(&state_key(&s), &BackupState::default(), Some(None)),
        ),
        (
            "0x03 compare-and-set",
            g.put(&state_key(&s), &BackupState::default(), Some(Some(1))),
        ),
        (
            "0x04 insert",
            g.put(&ck_key(&s), &Checkpoint::default(), Some(None)),
        ),
        (
            "0x04 compare-and-set",
            g.put(&ck_key(&s), &Checkpoint::default(), Some(Some(1))),
        ),
        (
            "0x01 insert",
            g.put(&policy_key(&s), &BackupPolicy::default(), Some(None)),
        ),
    ] {
        scope_violation(r, what);
    }
    let dest = DestinationKey {
        dest_id: [0xD1; 16],
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.put(&dest, &Destination::default(), Some(None)),
        "0x0E write",
    );
    // SEAM-03 INV-MD-02: DENY: the ticket's own kinds (coverage 0x0C, key dependency 0x0B) are not a restore's
    let coverage = BackupCoverageKey { namespace: ns(2) }.encode(&s).unwrap();
    scope_violation(g.get::<BackupCoverage>(&coverage), "0xB0 kind 0x0C get");
    let dep = BackupKeyDependencyKey {
        key_id: [0x0D; 16],
        key_version: 1,
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.put(&dep, &BackupKeyDependency::default(), Some(None)),
        "0xB0 kind 0x0B insert",
    );
    // SEAM-03 INV-MD-02: DENY: another 0xB0 kind (0x05) and another family (0xC0)
    let mut other_kind = record_key(&s);
    let at = other_kind.len() - 17;
    assert_eq!(other_kind[at], 0x06);
    other_kind[at] = 0x05;
    scope_violation(g.get::<RestoreRecord>(&other_kind), "0xB0 kind 0x05 get");
    let profile = NamespaceSecurityProfileKey { profile_version: 1 }
        .encode(&s)
        .unwrap();
    scope_violation(g.get::<NamespaceSecurityProfile>(&profile), "0xC0 get");
}

mod t43e_quota {
    //! S4.18 T4-3e (V7): a restore scope's quota rows, RestoreAdmin (start, abort, backstop) and RestoreStage (verify
    //! true-up, staging failure). ALLOW: its own namespace's namespace-scope 0x60 reservation (get, insert,
    //! compare-and-set, delete, the bounded range read) and its dimension 0x0004 shard 0 0x61 counter (get,
    //! compare-and-set). DENY: another namespace's key, a bucket-scope key, another dimension or shard, a shard insert or
    //! delete, a plain put, an unbounded or bucket-scope range read, and the same rows under BackupTicket. Each case
    //! runs under both scopes. The end-to-end ALLOW (the true-up under RestoreStage, the release under RestoreAdmin and
    //! RestoreStage, each in its own namespace through this gate) is CP-019's `restore_quota_tests`.
    use super::*;
    use crate::authority::{QuotaReservationKey, QuotaScope, ScopedRange, UsageCounterShardKey};
    use crate::key::KeyRange;
    use crate::records::quota::{QuotaReservation, UsageCounterShard};
    use nv_stx_types::id::{BucketId, ReservationId};

    fn st_scope(n: u8) -> MetadataScope {
        MetadataScope::for_test_restore_stage(
            tenant(),
            ns(n),
            RestoreId::from_bytes([0xD6; 16]).unwrap(),
            CommitId::from_bytes([0x79; 16]).unwrap(),
            deadline(),
        )
    }
    fn res_key(s: &MetadataScope, scope: QuotaScope) -> Vec<u8> {
        QuotaReservationKey {
            scope,
            reservation: ReservationId::from_bytes([0x51; 16]).unwrap(),
        }
        .encode(s)
        .unwrap()
    }
    fn shard_key(s: &MetadataScope, scope: QuotaScope, dimension: u16, shard: u16) -> Vec<u8> {
        UsageCounterShardKey {
            scope,
            dimension,
            shard,
        }
        .encode(s)
        .unwrap()
    }
    fn bucket() -> QuotaScope {
        QuotaScope::Bucket(BucketId::from_bytes([0x42; 16]).unwrap())
    }
    fn scopes() -> [MetadataScope; 2] {
        [ra_scope(2, Some(actor())), st_scope(2)]
    }

    #[test]
    fn t43e_allow_own_namespace_reservation_and_shard() {
        for s in scopes() {
            let p = s.purpose();
            let own = QuotaScope::Namespace(ns(2));
            let rk = res_key(&s, own);
            let sk = shard_key(&s, own, 0x0004, 0);
            let mut g = ScopeGate::new(&s).unwrap();
            // SEAM-03 INV-MD-02: ALLOW: the reservation read, inserted, moved by compare-and-set and deleted
            g.get::<QuotaReservation>(&rk).unwrap();
            g.put(&rk, &QuotaReservation::default(), Some(None))
                .unwrap_or_else(|e| panic!("{p:?} 0x60 insert: {e:?}"));
            g.put(&rk, &QuotaReservation::default(), Some(Some(3)))
                .unwrap();
            g.delete::<QuotaReservation>(&rk).unwrap();
            // SEAM-03 INV-MD-02: ALLOW: the namespace shard read and moved by compare-and-set
            g.get::<UsageCounterShard>(&sk).unwrap();
            g.put(&sk, &UsageCounterShard::default(), Some(Some(7)))
                .unwrap();
            // SEAM-03 INV-MD-02: ALLOW: the one range read of its own namespace-scope reservations, and a page after
            let r = ScopedRange::<QuotaReservation>::namespace_reservations(&ns(2));
            g.scan_range::<QuotaReservation>(&r.bounds(&s).unwrap())
                .unwrap_or_else(|e| panic!("{p:?} 0x60 range: {e:?}"));
            let after = QuotaReservationKey {
                scope: own,
                reservation: ReservationId::from_bytes([0x51; 16]).unwrap(),
            };
            g.scan_range::<QuotaReservation>(&r.after(after).bounds(&s).unwrap())
                .unwrap();
        }
    }

    #[test]
    fn t43e_deny_foreign_bucket_or_other_dimension_quota_rows() {
        for s in scopes() {
            let p = s.purpose();
            let mut g = ScopeGate::new(&s).unwrap();
            let foreign = QuotaScope::Namespace(ns(3));
            // SEAM-03 INV-MD-02: DENY: another namespace's 0x03 reservation and shard (keyed under its own header too)
            for (what, k) in [
                ("another namespace's 0x60", res_key(&s, foreign)),
                (
                    "another namespace's 0x60 under its header",
                    res_key(&st_scope(3), foreign),
                ),
            ] {
                scope_violation(g.get::<QuotaReservation>(&k), &format!("{p:?} {what} get"));
                scope_violation(
                    g.put(&k, &QuotaReservation::default(), Some(None)),
                    &format!("{p:?} {what} insert"),
                );
                scope_violation(
                    g.delete::<QuotaReservation>(&k),
                    &format!("{p:?} {what} delete"),
                );
            }
            for (what, k) in [
                (
                    "another namespace's 0x61",
                    shard_key(&s, foreign, 0x0004, 0),
                ),
                (
                    "another namespace's 0x61 under its header",
                    shard_key(&st_scope(3), foreign, 0x0004, 0),
                ),
                ("a bucket's 0x61", shard_key(&s, bucket(), 0x0004, 0)),
                (
                    "another dimension",
                    shard_key(&s, QuotaScope::Namespace(ns(2)), 0x0001, 0),
                ),
                (
                    "another shard",
                    shard_key(&s, QuotaScope::Namespace(ns(2)), 0x0004, 1),
                ),
            ] {
                scope_violation(g.get::<UsageCounterShard>(&k), &format!("{p:?} {what} get"));
                scope_violation(
                    g.put(&k, &UsageCounterShard::default(), Some(Some(1))),
                    &format!("{p:?} {what} cas"),
                );
                scope_violation(
                    g.put(&k, &UsageCounterShard::default(), Some(None)),
                    &format!("{p:?} {what} create"),
                );
                scope_violation(
                    g.delete::<UsageCounterShard>(&k),
                    &format!("{p:?} {what} delete"),
                );
            }
            // SEAM-03 INV-MD-02: DENY: a bucket-scope reservation of its own namespace
            let bk = res_key(&s, bucket());
            scope_violation(
                g.get::<QuotaReservation>(&bk),
                &format!("{p:?} bucket 0x60"),
            );
            scope_violation(
                g.put(&bk, &QuotaReservation::default(), Some(None)),
                &format!("{p:?} bucket 0x60 insert"),
            );
            // SEAM-03 INV-MD-02: DENY: the shard created, deleted or plainly put; the reservation plainly put
            let sk = shard_key(&s, QuotaScope::Namespace(ns(2)), 0x0004, 0);
            scope_violation(
                g.put(&sk, &UsageCounterShard::default(), Some(None)),
                &format!("{p:?} 0x61 insert"),
            );
            scope_violation(
                g.put(&sk, &UsageCounterShard::default(), None),
                &format!("{p:?} 0x61 plain put"),
            );
            scope_violation(
                g.delete::<UsageCounterShard>(&sk),
                &format!("{p:?} 0x61 delete"),
            );
            scope_violation(
                g.put(
                    &res_key(&s, QuotaScope::Namespace(ns(2))),
                    &QuotaReservation::default(),
                    None,
                ),
                &format!("{p:?} 0x60 plain put"),
            );
            // SEAM-03 INV-MD-02: DENY: an unbounded typed range read, the named one, the bucket-scope or whole-family
            // range, and a 0x61 range
            scope_violation(g.scan_of::<QuotaReservation>(), &format!("{p:?} scan_of"));
            scope_violation(g.scan(0x60), &format!("{p:?} named 0x60 range"));
            let lead = ScopedRange::<QuotaReservation>::lead_byte(0x04)
                .bounds(&s)
                .unwrap();
            scope_violation(
                g.scan_range::<QuotaReservation>(&lead),
                &format!("{p:?} bucket-scope range"),
            );
            let whole = ScopedRange::<QuotaReservation>::family()
                .bounds(&s)
                .unwrap();
            scope_violation(
                g.scan_range::<QuotaReservation>(&whole),
                &format!("{p:?} whole 0x60 range"),
            );
            let empty = KeyRange {
                start: whole.start.clone(),
                end: whole.start.clone(),
            };
            scope_violation(
                g.scan_range::<QuotaReservation>(&empty),
                &format!("{p:?} empty range"),
            );
            let shards = ScopedRange::<UsageCounterShard>::family()
                .bounds(&s)
                .unwrap();
            scope_violation(
                g.scan_range::<UsageCounterShard>(&shards),
                &format!("{p:?} 0x61 range"),
            );
        }
        // SEAM-03 INV-MD-02: DENY: the backup ticket reaches no quota row
        let t = MetadataScope::for_test_backup_ticket(
            tenant(),
            ns(2),
            CommitId::from_bytes([0x77; 16]).unwrap(),
            deadline(),
            Some(actor()),
        );
        let mut g = ScopeGate::new(&t).unwrap();
        let own = QuotaScope::Namespace(ns(2));
        scope_violation(
            g.get::<QuotaReservation>(&res_key(&t, own)),
            "ticket 0x60 get",
        );
        scope_violation(
            g.put(
                &shard_key(&t, own, 0x0004, 0),
                &UsageCounterShard::default(),
                Some(Some(1)),
            ),
            "ticket 0x61 cas",
        );
    }
}
